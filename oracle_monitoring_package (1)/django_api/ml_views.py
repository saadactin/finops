from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_http_methods
from django.views.decorators.csrf import csrf_exempt
from django.contrib.auth.decorators import login_required
from .auth_utils import permission_required, PERM_ML_VIEW, PERM_ML_RUN
from .models import SqlPerformanceMetric
from .ml_predictor import AWRPredictor
from datetime import datetime, timedelta
import json
import traceback
import pandas as pd

@csrf_exempt
@login_required(login_url='login')
@permission_required(PERM_ML_RUN)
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
        summary = predictor.generate_summary(snap_df, predictions, offenders, alerts)
        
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

@login_required(login_url='login')
@permission_required(PERM_ML_VIEW)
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

@login_required(login_url='login')
@permission_required(PERM_ML_VIEW)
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
