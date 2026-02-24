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
            return float(value)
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
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        snap_df = df.groupby(pd.Grouper(key='timestamp', freq='H')).agg({
            'elapsed_cpu': 'sum',
            'elapsed_io': 'sum'
        }).reset_index()
        
        snap_df = snap_df[(snap_df['elapsed_cpu'] > 0) | (snap_df['elapsed_io'] > 0)]
        snap_df['elapsed_cpu'] = snap_df['elapsed_cpu'].clip(lower=0)
        snap_df['elapsed_io'] = snap_df['elapsed_io'].clip(lower=0)
        
        self.cpu_max_value = snap_df['elapsed_cpu'].quantile(0.95)
        if self.cpu_max_value == 0:
            self.cpu_max_value = snap_df['elapsed_cpu'].max()
        if self.cpu_max_value == 0:
            self.cpu_max_value = 1.0
        
        return df, snap_df
    
    def detect_anomalies(self, snap_df):
        """Detect performance anomalies"""
        if len(snap_df) < 2:
            snap_df['anomaly'] = False
            return snap_df
            
        model = IsolationForest(contamination=0.1, random_state=42)
        anomalies = model.fit_predict(snap_df[['elapsed_cpu', 'elapsed_io']])
        snap_df['anomaly'] = anomalies == -1
        
        with open(self.output_dir / 'anomaly_model.pkl', 'wb') as f:
            pickle.dump(model, f)
        
        return snap_df

    def get_top_offenders(self, raw_df, snap_df):
        """Find problematic SQL"""
        offenders = raw_df.groupby(['sql_id', 'sql_text']).agg({
            'elapsed_cpu': 'sum',
            'elapsed_io': 'sum'
        }).reset_index().sort_values('elapsed_cpu', ascending=False)
        
        offenders['cpu_pct'] = offenders['elapsed_cpu'].apply(self.convert_to_percentage)
        return offenders.head(20)

    def forecast(self, snap_df, periods=24):
        """Create CPU/IO forecasts"""
        def run_prophet(series, name):
            df = pd.DataFrame({
                'ds': pd.to_datetime(snap_df['timestamp']).dt.tz_localize(None),
                'y': np.maximum(series.values, 1.0)
            })
            
            model = Prophet(daily_seasonality='auto', seasonality_mode='multiplicative', 
                          yearly_seasonality=False, weekly_seasonality=False)
            model.fit(df)
            
            future = model.make_future_dataframe(periods=periods, freq='H')
            forecast = model.predict(future)
            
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
    

    def estimate_sql_costs(self, snap_df, offenders):
        """Estimate costs based on SQL performance data"""
        if len(snap_df) == 0:
            return {}
        
        # Much lower cost rates for microsecond-based CPU time
        cpu_cost_per_unit = 0.000000001  # $0.000000001 per microsecond
        io_cost_per_gb = 0.00000001      # $0.00000001 per I/O operation
        
        avg_cpu_cost = snap_df['elapsed_cpu'].mean() * cpu_cost_per_unit
        avg_io_cost = snap_df['elapsed_io'].mean() * io_cost_per_gb
        
        current_hourly = avg_cpu_cost + avg_io_cost
        
        top_sql_cost = 0
        if len(offenders) > 0:
            top_sql_cpu = offenders.head(5)['elapsed_cpu'].sum()
            top_sql_cost = top_sql_cpu * cpu_cost_per_unit * 1.2
        
        return {
            'current_hourly_cost': round(current_hourly, 4),
            'daily_cost': round(current_hourly * 24, 2),
            'monthly_cost': round(current_hourly * 24 * 30, 2),
            'predicted_spike_cost': round(top_sql_cost, 4),
            'cost_trend': 'UP' if top_sql_cost > current_hourly else 'STABLE'
        }



    def generate_summary(self, snap_df, predictions, offenders, alerts):
        """Generate prediction summary with costs"""
        cost_estimate = self.estimate_sql_costs(snap_df, offenders)
        
        return {
            'timestamp': datetime.now().isoformat(),
            'total_snapshots': len(snap_df),
            'anomalies_detected': int(snap_df['anomaly'].sum()),
            'future_alerts': len(alerts),
            'avg_predicted_cpu_pct': float(self.convert_to_percentage(predictions['cpu_forecast'].mean())),
            'max_predicted_cpu_pct': float(self.convert_to_percentage(predictions['cpu_forecast'].max())),
            'top_sql_id': offenders.iloc[0]['sql_id'] if len(offenders) > 0 else None,
            'top_sql_cpu_pct': float(offenders.iloc[0]['cpu_pct']) if len(offenders) > 0 else 0,
            'risk_level': 'HIGH' if predictions['cpu_forecast'].max() > snap_df['elapsed_cpu'].quantile(0.9) else 'MEDIUM',
            'cost_estimate': cost_estimate
        }


class EnhancedCostPredictor:
    def __init__(self, output_dir='media/predictions'):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        self.cost_rates = {
            'cpu_per_core_hour': 0.05,
            'memory_per_gb_hour': 0.01,
            'storage_per_gb_month': 0.10,
            'network_per_gb': 0.09
        }
    
    def _calculate_severity(self, spike_value, baseline):
        """Calculate spike severity"""
        ratio = spike_value / baseline if baseline > 0 else 1
        if ratio > 5: return 'CRITICAL'
        elif ratio > 3: return 'HIGH'
        elif ratio > 2: return 'MEDIUM'
        return 'LOW'
    
    def detect_spikes(self, metrics_df):
        """Detect performance spikes"""
        spikes = []
        
        for metric in ['cpu_percent', 'memory_percent', 'logical_reads']:
            if metric not in metrics_df.columns:
                continue
                
            values = metrics_df[metric].values
            if len(values) < 10:
                continue
                
            baseline = np.percentile(values, 75)
            threshold = baseline * 2.5
            spike_indices = np.where(values > threshold)[0]
            
            for idx in spike_indices:
                spikes.append({
                    'timestamp': metrics_df.iloc[idx]['timestamp'],
                    'metric': metric,
                    'baseline': baseline,
                    'spike_value': values[idx],
                    'severity': self._calculate_severity(values[idx], baseline)
                })
        
        return spikes
    
    def estimate_costs(self, metrics_df):
        """Estimate infrastructure costs"""
        if len(metrics_df) == 0:
            return {}
            
        avg_cpu = metrics_df['cpu_percent'].mean() / 100
        avg_memory = metrics_df['memory_percent'].mean() / 100
        avg_storage = metrics_df.get('disk_used_percent', pd.Series([0])).mean() / 100
        
        hourly_cpu_cost = avg_cpu * 4 * self.cost_rates['cpu_per_core_hour']
        hourly_memory_cost = avg_memory * 16 * self.cost_rates['memory_per_gb_hour']
        monthly_storage_cost = avg_storage * 100 * self.cost_rates['storage_per_gb_month']
        
        total_hourly = hourly_cpu_cost + hourly_memory_cost
        total_monthly = total_hourly * 24 * 30 + monthly_storage_cost
        
        return {
            'hourly_cost': round(total_hourly, 4),
            'daily_cost': round(total_hourly * 24, 2),
            'monthly_cost': round(total_monthly, 2),
            'cost_breakdown': {
                'cpu': round(hourly_cpu_cost, 4),
                'memory': round(hourly_memory_cost, 4),
                'storage': round(monthly_storage_cost / (24 * 30), 4)
            }
        }
    
    def predict_cost_trends(self, cost_history):
        """Predict cost trends"""
        if len(cost_history) < 7:
            return None
            
        df = pd.DataFrame({
            'ds': pd.to_datetime(cost_history['timestamp']),
            'y': cost_history['total_cost']
        })
        
        model = Prophet(daily_seasonality=True, yearly_seasonality=False)
        model.fit(df)
        
        future = model.make_future_dataframe(periods=7, freq='D')
        forecast = model.predict(future)
        
        return {
            'predicted_costs': forecast['yhat'].tail(7).tolist(),
            'trend': 'UP' if forecast['yhat'].iloc[-1] > forecast['yhat'].iloc[-7] else 'DOWN'
        }



class SQLServerPredictor:
    def __init__(self, output_dir='media/predictions'):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def prepare_sqlserver_data(self, snapshots):
        """Convert SQL Server snapshots to DataFrame"""
        data = []
        for snapshot in snapshots:
            resource_util = snapshot.resource_utilization or {}
            session_activity = snapshot.session_activity or {}
            
            # Get disk from resource_utilization
            disk_pct = float(resource_util.get('disk_used_percent', 0))
            
            data.append({
                'timestamp': snapshot.timestamp,
                'cpu_percent': resource_util.get('db_cpu_pct', 0),
                'memory_percent': resource_util.get('memory_pct', 0),
                'disk_percent': disk_pct,
                'active_sessions': session_activity.get('active_sessions', 0),
                'blocked_sessions': session_activity.get('blocked_sessions', 0),
                'logical_reads': resource_util.get('logical_reads_sec', 0),
                'health_score': snapshot.health_score,
                'page_life_expectancy': resource_util.get('page_life_expectancy', 0)
            })
        
        df = pd.DataFrame(data)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        
        snap_df = df.groupby(pd.Grouper(key='timestamp', freq='H')).agg({
            'cpu_percent': 'mean',
            'memory_percent': 'mean',
            'disk_percent': 'mean',
            'active_sessions': 'mean',
            'blocked_sessions': 'sum',
            'logical_reads': 'sum',
            'health_score': 'mean',
            'page_life_expectancy': 'mean'
        }).reset_index()
        
        snap_df = snap_df[
            (snap_df['cpu_percent'] > 0) | 
            (snap_df['memory_percent'] > 0) | 
            (snap_df['active_sessions'] > 0)
        ].copy()
        
        snap_df = snap_df.fillna(0)
        
        return df, snap_df



        
    def detect_anomalies(self, snap_df):
        """Detect SQL Server performance anomalies"""
        if len(snap_df) < 2:
            snap_df['anomaly'] = False
            return snap_df
            
        features = ['cpu_percent', 'memory_percent', 'disk_percent', 'active_sessions', 'blocked_sessions']
        snap_df[features] = snap_df[features].fillna(0)
        model = IsolationForest(contamination=0.1, random_state=42)
        anomalies = model.fit_predict(snap_df[features])
        snap_df['anomaly'] = anomalies == -1
        
        return snap_df
    
    def forecast_sqlserver(self, snap_df, periods=24):
        """Forecast SQL Server metrics"""
        def run_prophet(series, name):
            clean_series = series.fillna(0)
            df = pd.DataFrame({
                'ds': pd.to_datetime(snap_df['timestamp']).dt.tz_localize(None),
                'y': np.maximum(clean_series.values, 0.1)
            })
            
            model = Prophet(daily_seasonality=True, weekly_seasonality=False)
            model.fit(df)
            
            future = model.make_future_dataframe(periods=periods, freq='H')
            forecast = model.predict(future)
            
            return np.maximum(forecast['yhat'].tail(periods).values, 0)
        
        cpu_forecast = run_prophet(snap_df['cpu_percent'], 'cpu')
        memory_forecast = run_prophet(snap_df['memory_percent'], 'memory')
        disk_forecast = run_prophet(snap_df['disk_percent'], 'disk')
        sessions_forecast = run_prophet(snap_df['active_sessions'], 'sessions')
        
        return {
            'cpu_forecast': cpu_forecast,
            'memory_forecast': memory_forecast,
            'disk_forecast': disk_forecast,
            'sessions_forecast': sessions_forecast
        }
    
    def detect_spikes(self, snap_df):
        """Detect SQL Server performance spikes"""
        spikes = []
        
        for metric in ['cpu_percent', 'memory_percent', 'disk_percent', 'blocked_sessions']:
            if metric not in snap_df.columns:
                continue
                
            values = snap_df[metric].fillna(0).values
            if len(values) < 5:
                continue
                
            baseline = np.percentile(values[values > 0], 75) if np.any(values > 0) else 0
            if baseline == 0:
                continue
                
            threshold = baseline * 2.0
            spike_indices = np.where(values > threshold)[0]
            
            for idx in spike_indices:
                severity = 'CRITICAL' if values[idx] > baseline * 3 else 'HIGH'
                spikes.append({
                    'timestamp': snap_df.iloc[idx]['timestamp'],
                    'metric': metric,
                    'baseline': float(baseline),
                    'spike_value': float(values[idx]),
                    'severity': severity
                })
        
        return spikes
    
    def estimate_sqlserver_costs(self, snap_df):
        """Estimate SQL Server costs based on usage"""
        if len(snap_df) == 0:
            return {}
        
        cpu_cost_per_core = 0.25
        memory_cost_per_gb = 0.03
        storage_cost_per_gb = 0.10
        
        avg_cpu = snap_df['cpu_percent'].fillna(0).mean() / 100
        avg_memory = snap_df['memory_percent'].fillna(0).mean() / 100
        avg_disk = snap_df['disk_percent'].fillna(0).mean() / 100
        
        hourly_cost = (avg_cpu * 8 * cpu_cost_per_core) + (avg_memory * 32 * memory_cost_per_gb)
        monthly_storage = avg_disk * 500 * storage_cost_per_gb
        
        avg_sessions = snap_df['active_sessions'].fillna(0).mean()
        if avg_sessions > 100:
            hourly_cost += 0.10
        
        return {
            'current_hourly_cost': round(hourly_cost, 4),
            'daily_cost': round(hourly_cost * 24, 2),
            'monthly_cost': round(hourly_cost * 24 * 30 + monthly_storage, 2),
            'storage_cost': round(monthly_storage, 2),
            'cost_trend': 'UP' if avg_sessions > 50 else 'STABLE'
        }
    
    def generate_sqlserver_summary(self, snap_df, predictions, spikes):
        """Generate SQL Server prediction summary"""
        cost_estimate = self.estimate_sqlserver_costs(snap_df)
        
        return {
            'timestamp': datetime.now().isoformat(),
            'total_snapshots': len(snap_df),
            'anomalies_detected': int(snap_df['anomaly'].sum()),
            'avg_predicted_cpu': float(predictions['cpu_forecast'].mean()),
            'max_predicted_cpu': float(predictions['cpu_forecast'].max()),
            'avg_predicted_memory': float(predictions['memory_forecast'].mean()),
            'avg_predicted_disk': float(predictions['disk_forecast'].mean()),
            'max_predicted_disk': float(predictions['disk_forecast'].max()),
            'avg_predicted_sessions': float(predictions['sessions_forecast'].mean()),
            'avg_health_score': float(snap_df['health_score'].fillna(0).mean()),
            'spikes_detected': len(spikes),
            'cost_estimate': cost_estimate
        }
