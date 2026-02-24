from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_http_methods
from django.views.decorators.csrf import csrf_exempt
from .models import SqlPerformanceMetric
from .ml_predictor import AWRPredictor
from datetime import datetime, timedelta
import json
import traceback
import pandas as pd
from .ml_predictor import SQLServerPredictor



def generate_summary_with_costs(predictor, snap_df, predictions, offenders, alerts):
    """Generate prediction summary with costs"""
    # Cost estimation
    cpu_cost_per_unit = 0.000000001
    io_cost_per_gb = 0.00000001
    
    avg_cpu_cost = snap_df['elapsed_cpu'].mean() * cpu_cost_per_unit
    avg_io_cost = snap_df['elapsed_io'].mean() * io_cost_per_gb
    current_hourly = avg_cpu_cost + avg_io_cost
    
    top_sql_cost = 0
    if len(offenders) > 0:
        top_sql_cpu = offenders.head(5)['elapsed_cpu'].sum()
        top_sql_cost = top_sql_cpu * cpu_cost_per_unit * 1.2
    
    cost_estimate = {
        'current_hourly_cost': round(current_hourly, 4),
        'daily_cost': round(current_hourly * 24, 2),
        'monthly_cost': round(current_hourly * 24 * 30, 2),
        'predicted_spike_cost': round(top_sql_cost, 4),
        'cost_trend': 'UP' if top_sql_cost > current_hourly else 'STABLE'
    }
    
    return {
        'timestamp': datetime.now().isoformat(),
        'total_snapshots': len(snap_df),
        'anomalies_detected': int(snap_df['anomaly'].sum()),
        'future_alerts': len(alerts),
        'avg_predicted_cpu_pct': float(predictor.convert_to_percentage(predictions['cpu_forecast'].mean())),
        'max_predicted_cpu_pct': float(predictor.convert_to_percentage(predictions['cpu_forecast'].max())),
        'top_sql_id': offenders.iloc[0]['sql_id'] if len(offenders) > 0 else None,
        'top_sql_cpu_pct': float(offenders.iloc[0]['cpu_pct']) if len(offenders) > 0 else 0,
        'risk_level': 'HIGH' if predictions['cpu_forecast'].max() > snap_df['elapsed_cpu'].quantile(0.9) else 'MEDIUM',
        'cost_estimate': cost_estimate
    }

@csrf_exempt
@require_http_methods(["GET", "POST"])
def run_prediction(request):
    """Run ML prediction on recent SQL metrics"""
    try:
        cutoff = datetime.now() - timedelta(days=7)
        sql_metrics = SqlPerformanceMetric.objects.filter(timestamp__gte=cutoff)
        
        count = sql_metrics.count()
        
        if count < 10:
            return JsonResponse({
                'error': f'Insufficient data for prediction. Found {count} records, need at least 10.',
                'current_count': count
            }, status=400)
        
        predictor = AWRPredictor()
        raw_df, snap_df = predictor.prepare_data_from_db(sql_metrics)
        
        if len(snap_df) < 5:
            return JsonResponse({
                'error': f'Insufficient hourly snapshots. Found {len(snap_df)} hours, need at least 5.',
                'current_count': count
            }, status=400)
        
        snap_df = predictor.detect_anomalies(snap_df)
        offenders = predictor.get_top_offenders(raw_df, snap_df)
        predictions = predictor.forecast(snap_df, periods=24)
        alerts = predictor.predict_alerts(predictions, snap_df, offenders)
        summary = generate_summary_with_costs(predictor, snap_df, predictions, offenders, alerts)
        
        # Add historical data for chart
        historical_data = {
            'timestamps': pd.to_datetime(snap_df['timestamp']).dt.strftime('%Y-%m-%d %H:%M').tolist(),
            'cpu_values': [float(predictor.convert_to_percentage(v)) for v in snap_df['elapsed_cpu'].tolist()],
            'io_values': snap_df['elapsed_io'].tolist(),
            'anomaly_indices': snap_df[snap_df['anomaly']].index.tolist()
        }
        
        output_data = {
            'summary': summary,
            'historical': historical_data,
            'predictions': {
                'cpu_forecast': [float(predictor.convert_to_percentage(v)) for v in predictions['cpu_forecast']],
                'io_forecast': predictions['io_forecast'].tolist()
            },
            'top_offenders': offenders.to_dict('records')[:10],
            'alerts': alerts.to_dict('records') if not alerts.empty else []
        }
        
        with open(predictor.output_dir / 'latest_prediction.json', 'w') as f:
            json.dump(output_data, f, indent=2)
        
        return JsonResponse(output_data)
        
    except Exception as e:
        error_trace = traceback.format_exc()
        print(f"Prediction error: {error_trace}")
        return JsonResponse({
            'error': f'Prediction failed: {str(e)}',
            'details': error_trace
        }, status=500)

@require_http_methods(["GET"])
def prediction_dashboard(request):
    """Display prediction dashboard"""
    try:
        predictor = AWRPredictor()
        prediction_file = predictor.output_dir / 'latest_prediction.json'
        
        if prediction_file.exists():
            with open(prediction_file, 'r') as f:
                data = json.load(f)
        else:
            data = None
        
        return render(request, 'prediction_dashboard.html', {'data': data})
    
    except Exception as e:
        return render(request, 'prediction_dashboard.html', {'error': str(e)})

@require_http_methods(["GET"])
def get_latest_prediction(request):
    """API endpoint for latest prediction"""
    try:
        predictor = AWRPredictor()
        prediction_file = predictor.output_dir / 'latest_prediction.json'
        
        if prediction_file.exists():
            with open(prediction_file, 'r') as f:
                data = json.load(f)
            return JsonResponse(data)
        else:
            return JsonResponse({'error': 'No predictions available'}, status=404)
    
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)



from .ml_predictor import SQLServerPredictor

@csrf_exempt
@require_http_methods(["GET", "POST"])
def run_sqlserver_prediction(request):
    """Run ML prediction for SQL Server"""
    try:
        from .models import SqlServerDbSnapshot
        
        cutoff = datetime.now() - timedelta(days=7)
        snapshots = SqlServerDbSnapshot.objects.filter(timestamp__gte=cutoff)
        
        if snapshots.count() < 5:
            return JsonResponse({'error': 'Insufficient SQL Server data'}, status=400)
        
        predictor = SQLServerPredictor()
        raw_df, snap_df = predictor.prepare_sqlserver_data(snapshots)
        
        snap_df = predictor.detect_anomalies(snap_df)
        predictions = predictor.forecast_sqlserver(snap_df, periods=24)
        spikes = predictor.detect_spikes(snap_df)
        summary = predictor.generate_sqlserver_summary(snap_df, predictions, spikes)
        
        output_data = {
            'summary': summary,
            'predictions': {
                'cpu_forecast': predictions['cpu_forecast'].tolist(),
                'memory_forecast': predictions['memory_forecast'].tolist(),
                'sessions_forecast': predictions['sessions_forecast'].tolist()
            },
            'spikes': spikes
        }
        
        return JsonResponse(output_data)
        
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)


@require_http_methods(["GET"])
def sqlserver_prediction_dashboard(request):
    """Display SQL Server prediction dashboard"""
    try:
        predictor = SQLServerPredictor()
        prediction_file = predictor.output_dir / 'latest_sqlserver_prediction.json'
        
        if prediction_file.exists():
            with open(prediction_file, 'r') as f:
                data = json.load(f)
        else:
            data = None
        
        return render(request, 'sqlserver_prediction_dashboard.html', {'data': data})
    except Exception as e:
        return render(request, 'sqlserver_prediction_dashboard.html', {'error': str(e)})


@csrf_exempt
@require_http_methods(["POST"])
def run_sqlserver_prediction_full(request):
    """Run full SQL Server ML prediction"""
    try:
        from .models import SqlServerDbSnapshot
        
        cutoff = datetime.now() - timedelta(days=7)
        snapshots = SqlServerDbSnapshot.objects.filter(timestamp__gte=cutoff)
        
        if snapshots.count() < 5:
            return JsonResponse({'error': f'Insufficient data. Found {snapshots.count()}, need 5+'}, status=400)
        
        predictor = SQLServerPredictor()
        raw_df, snap_df = predictor.prepare_sqlserver_data(snapshots)
        snap_df = predictor.detect_anomalies(snap_df)
        predictions = predictor.forecast_sqlserver(snap_df, periods=24)
        spikes = predictor.detect_spikes(snap_df)
        summary = predictor.generate_sqlserver_summary(snap_df, predictions, spikes)
        
        top_waits = []
        for snapshot in snapshots.order_by('-timestamp')[:1]:
            waits_data = snapshot.waits or {}
            top_waits_list = waits_data.get('top_waits', [])
            top_waits = sorted(top_waits_list, key=lambda x: x.get('time_waited_micro', 0), reverse=True)[:10]
        
        # Debug and extract sessions
        sessions_data = []
        for snapshot in snapshots.order_by('-timestamp')[:1]:
            session_activity = snapshot.session_activity or {}
            print(f"DEBUG: session_activity keys: {session_activity.keys()}")  # ADD THIS
            print(f"DEBUG: sessions in data: {len(session_activity.get('sessions', []))}")  # ADD THIS
            sessions_list = session_activity.get('sessions', [])
            sessions_data = [{
                'spid': s.get('session_id', '-'),
                'status': s.get('status', '-'),
                'login': s.get('login_name', '-'),
                'hostname': s.get('host_name', '-'),
                'blkby': s.get('blocking_session_id', 0) or '-',
                'dbname': s.get('database_name', '-'),
                'command': s.get('command', '-'),
                'cputime': s.get('cpu_time', 0),
                'diskio': s.get('reads', 0),
                'lastbatch': s.get('last_request_start_time', '-'),
                'programname': s.get('program_name', '-')
            } for s in sessions_list]
            print(f"DEBUG: sessions_data count: {len(sessions_data)}")  # ADD THIS the deugged - kartik

    


        
        historical_data = {
            'timestamps': pd.to_datetime(snap_df['timestamp']).dt.strftime('%Y-%m-%d %H:%M').tolist(),
            'cpu_values': snap_df['cpu_percent'].tolist(),
            'memory_values': snap_df['memory_percent'].tolist(),
            'disk_values': snap_df['disk_percent'].tolist(),
            'sessions_values': snap_df['active_sessions'].tolist()
        }

        output_data = {
            'summary': summary,
            'historical': historical_data,
            'predictions': {
                'cpu_forecast': predictions['cpu_forecast'].tolist(),
                'memory_forecast': predictions['memory_forecast'].tolist(),
                'disk_forecast': predictions['disk_forecast'].tolist(),
                'sessions_forecast': predictions['sessions_forecast'].tolist()
            },
            'spikes': spikes,
            'top_waits': [{'wait_type': w.get('event', ''), 'total_waits': w.get('total_waits', 0), 'wait_time_ms': w.get('time_waited_micro', 0)/1000} for w in top_waits],
            'sessions': sessions_data  # ADD THIS LINE
        }



        with open(predictor.output_dir / 'latest_sqlserver_prediction.json', 'w') as f:
            json.dump(output_data, f, indent=2)
        
        return JsonResponse(output_data)
    except Exception as e:
        return JsonResponse({'error': str(e), 'details': traceback.format_exc()}, status=500)
