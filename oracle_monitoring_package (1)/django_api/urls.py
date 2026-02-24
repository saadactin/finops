

from django.urls import path
from . import views, ml_views
from django.urls import path
from .views import (
    receive_agent_data, login_view, dashboard, logout_view, agent_detail, issue_analysis,
    root_cause_detail, sql_detail, agent_time_drilldown, notifications_view, status_breakdown,
    export_agent_csv, export_agent_pdf, generate_rca_report,sqlserver_dashboard, sqlserver_agent_detail,
    azure_cloud_register, azure_cloud_inventory, azure_cloud_cost_dashboard,
    oracle_cloud_register, oracle_cloud_inventory, cloud_provider_placeholder, oracle_cloud_cost_dashboard,
    aws_cloud_register, aws_cloud_inventory, aws_cloud_cost_dashboard, infra_target_register, infra_instance_detail,
    infra_instances_overview, infra_toggle_monitoring, user_management
)

urlpatterns = [
    path('', login_view, name='login'),
    path('dashboard/', dashboard, name='dashboard'),
    path('user-management/', user_management, name='user_management'),
    path('sqlserver/dashboard/', sqlserver_dashboard, name='sqlserver_dashboard'),
    path('sqlserver/agent/<str:agent_name>/', sqlserver_agent_detail, name='sqlserver_agent_detail'),
    path('cloud/oracle/register/', oracle_cloud_register, name='oracle_cloud_register'),
    path('cloud/oracle/', oracle_cloud_inventory, name='oracle_cloud_inventory'),
    path('cloud/oracle/cost/', oracle_cloud_cost_dashboard, name='oracle_cloud_cost_dashboard'),
    path('cloud/azure/register/', azure_cloud_register, name='azure_cloud_register'),
    path('cloud/azure/', azure_cloud_inventory, name='azure_cloud_inventory'),
    path('cloud/azure/cost/', azure_cloud_cost_dashboard, name='azure_cloud_cost_dashboard'),
    path('cloud/aws/register/', aws_cloud_register, name='aws_cloud_register'),
    path('cloud/aws/', aws_cloud_inventory, name='aws_cloud_inventory'),
    path('cloud/aws/cost/', aws_cloud_cost_dashboard, name='aws_cloud_cost_dashboard'),
    path('cloud/<str:provider>/', cloud_provider_placeholder, name='cloud_provider_placeholder'),
    path('infra/register-target/', infra_target_register, name='infra_target_register'),
    path('infra/instances/', infra_instances_overview, name='infra_instances_overview'),
    path('infra/instance/<str:agent_name>/toggle-monitoring/', infra_toggle_monitoring, name='infra_toggle_monitoring'),
    path('infra/instance/<str:agent_name>/', infra_instance_detail, name='infra_instance_detail'),
    path('dashboard/status/<str:level>/', status_breakdown, name='status_breakdown'),
    path('agent/<str:agent_name>/', agent_detail, name='agent_detail'),
    path('agent/<str:agent_name>/drilldown/', agent_time_drilldown, name='agent_time_drilldown'),
    path('agent/<str:agent_name>/rca-report/', generate_rca_report, name='generate_rca_report'),
    path('agent/<str:agent_name>/export/csv/', export_agent_csv, name='export_agent_csv'),
    path('agent/<str:agent_name>/export/pdf/', export_agent_pdf, name='export_agent_pdf'),
    path('issues/', issue_analysis, name='issue_analysis'),
    path('root-cause/', root_cause_detail, name='root_cause_detail'),
    path('sql/<str:sql_id>/', sql_detail, name='sql_detail'),
    path('notifications/', notifications_view, name='notifications'),
    path('logout/', logout_view, name='logout'),
    path('agent-data/', receive_agent_data, name='agent-data'),
    path('ml/dashboard/', ml_views.prediction_dashboard, name='ml_dashboard'),
    path('ml/run-prediction/', ml_views.run_prediction, name='run_prediction'),
    path('ml/latest/', ml_views.get_latest_prediction, name='latest_prediction'),
    path('external-agents/', views.external_agents_view, name='external_agents'),
    path('external-agents/<str:hostname>/', views.external_agent_detail_view, name='external_agent_detail'),
    path('external-agents/<str:hostname>/action/', views.external_agent_action_view, name='external_agent_action'),
    path('ml/sqlserver-prediction/', ml_views.run_sqlserver_prediction, name='sqlserver_prediction'),
    path('ml/sqlserver-prediction/', ml_views.run_sqlserver_prediction, name='sqlserver_prediction'),
    path('ml/sqlserver-dashboard/', ml_views.sqlserver_prediction_dashboard, name='sqlserver_ml_dashboard'),
    path('ml/sqlserver-dashboard/run/', ml_views.run_sqlserver_prediction_full, name='run_sqlserver_prediction_full'),
]
