import pandas as pd
import numpy as np
import pickle
from pathlib import Path
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from prophet import Prophet
import warnings

warnings.filterwarnings("ignore")

class AWRPredictor:
    def __init__(self, output_dir='media/predictions'):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.cpu_max_value = None
        
    def convert_to_percentage(self, value):
        if self.cpu_max_value is None or self.cpu_max_value == 0:
            return float(value)  # Return raw value if no max
        return (value / self.cpu_max_value) * 100
    
    def prepare_data_from_db(self, sql_metrics):
        """Convert Django QuerySet to DataFrame"""
        data = []
        for metric in sql_metrics:
            data.append({
                'sql_id': metric.sql_id,
                'sql_text': metric.sql_text or '',
                'elapsed_cpu': float(metric.cpu_time_delta or 0),
                'elapsed_io': float(metric.elapsed_time_delta or 0),
                'timestamp': metric.timestamp
            })
        
        df = pd.DataFrame(data)
        
        # Aggregate by hour
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        snap_df = df.groupby(pd.Grouper(key='timestamp', freq='H')).agg({
            'elapsed_cpu': 'sum',
            'elapsed_io': 'sum'
        }).reset_index()
        
        # Remove rows with zero values
        snap_df = snap_df[(snap_df['elapsed_cpu'] > 0) | (snap_df['elapsed_io'] > 0)]
        
        snap_df['elapsed_cpu'] = snap_df['elapsed_cpu'].clip(lower=0)
        snap_df['elapsed_io'] = snap_df['elapsed_io'].clip(lower=0)
        
        # Set max value for percentage calculation
        self.cpu_max_value = snap_df['elapsed_cpu'].quantile(0.95)
        if self.cpu_max_value == 0:
            self.cpu_max_value = snap_df['elapsed_cpu'].max()
        if self.cpu_max_value == 0:
            self.cpu_max_value = 1.0  # Prevent division by zero
        
        return df, snap_df
    
    def detect_anomalies(self, snap_df):
        """Detect performance anomalies"""
        if len(snap_df) < 2:
            snap_df['anomaly'] = False
            return snap_df
            
        model = IsolationForest(contamination=0.1, random_state=42)
        anomalies = model.fit_predict(snap_df[['elapsed_cpu', 'elapsed_io']])
        snap_df['anomaly'] = anomalies == -1
        
        # Save model
        with open(self.output_dir / 'anomaly_model.pkl', 'wb') as f:
            pickle.dump(model, f)
        
        return snap_df
    
    # def get_top_offenders(self, raw_df, snap_df):
    #     """Find problematic SQL"""
    #     spike_times = snap_df[snap_df['anomaly']]['timestamp'].tolist()
        
    #     if spike_times:
    #         spike_sql = raw_df[raw_df['timestamp'].isin(spike_times)]
    #     else:
    #         spike_sql = raw_df.nlargest(100, 'elapsed_cpu')
        
    #     if len(spike_sql) == 0:
    #         spike_sql = raw_df.nlargest(20, 'elapsed_cpu')
        
    #     offenders = spike_sql.groupby(['sql_id', 'sql_text']).agg({
    #         'elapsed_cpu': 'sum',
    #         'elapsed_io': 'sum'
    #     }).reset_index().sort_values('elapsed_cpu', ascending=False)
        
    #     offenders['cpu_pct'] = offenders['elapsed_cpu'].apply(self.convert_to_percentage)
        
    #     return offenders.head(20)

    def get_top_offenders(self, raw_df, snap_df):
        """Find problematic SQL - get top 20 by CPU regardless of anomalies"""
        # Get all SQL queries, sorted by CPU usage
        offenders = raw_df.groupby(['sql_id', 'sql_text']).agg({
            'elapsed_cpu': 'sum',
            'elapsed_io': 'sum'
        }).reset_index().sort_values('elapsed_cpu', ascending=False)
        
        offenders['cpu_pct'] = offenders['elapsed_cpu'].apply(self.convert_to_percentage)
        
        # Return top 20 (or all if less than 20)
        return offenders.head(20)


    def forecast(self, snap_df, periods=24):
        """Create CPU/IO forecasts"""
        def run_prophet(series, name):
            # Remove timezone from timestamps for Prophet
            df = pd.DataFrame({
                'ds': pd.to_datetime(snap_df['timestamp']).dt.tz_localize(None),
                'y': np.maximum(series.values, 1.0)
            })
            
            model = Prophet(daily_seasonality='auto', seasonality_mode='multiplicative', 
                          yearly_seasonality=False, weekly_seasonality=False)
            model.fit(df)
            
            future = model.make_future_dataframe(periods=periods, freq='H')
            forecast = model.predict(future)
            
            # Save model
            with open(self.output_dir / f'{name}_model.pkl', 'wb') as f:
                pickle.dump(model, f)
            
            return np.maximum(forecast['yhat'].tail(periods).values, 0), model
        
        cpu_forecast, cpu_model = run_prophet(snap_df['elapsed_cpu'], 'cpu')
        io_forecast, io_model = run_prophet(snap_df['elapsed_io'], 'io')
        
        return {
            'cpu_forecast': cpu_forecast,
            'io_forecast': io_forecast,
            'cpu_model': cpu_model,
            'io_model': io_model
        }
    
    def predict_alerts(self, predictions, snap_df, offenders):
        """Predict future SQL spikes"""
        cpu_threshold = snap_df['elapsed_cpu'].quantile(0.8)
        
        alerts = []
        for i, cpu_val in enumerate(predictions['cpu_forecast']):
            if cpu_val > cpu_threshold:
                for _, sql in offenders.head(3).iterrows():
                    alerts.append({
                        'hour': i + 1,
                        'predicted_cpu': float(cpu_val),
                        'predicted_cpu_pct': self.convert_to_percentage(cpu_val),
                        'sql_id': sql['sql_id'],
                        'sql_text': sql['sql_text'][:100],
                        'historical_cpu_pct': float(sql['cpu_pct']),
                        'risk_level': 'HIGH' if cpu_val > cpu_threshold * 1.5 else 'MEDIUM'
                    })
        
        return pd.DataFrame(alerts)
    
    def generate_summary(self, snap_df, predictions, offenders, alerts):
        """Generate prediction summary"""
        return {
            'timestamp': datetime.now().isoformat(),
            'total_snapshots': len(snap_df),
            'anomalies_detected': int(snap_df['anomaly'].sum()),
            'future_alerts': len(alerts),
            'avg_predicted_cpu_pct': float(self.convert_to_percentage(predictions['cpu_forecast'].mean())),
            'max_predicted_cpu_pct': float(self.convert_to_percentage(predictions['cpu_forecast'].max())),
            'top_sql_id': offenders.iloc[0]['sql_id'] if len(offenders) > 0 else None,
            'top_sql_cpu_pct': float(offenders.iloc[0]['cpu_pct']) if len(offenders) > 0 else 0,
            'risk_level': 'HIGH' if predictions['cpu_forecast'].max() > snap_df['elapsed_cpu'].quantile(0.9) else 'MEDIUM'
        }
