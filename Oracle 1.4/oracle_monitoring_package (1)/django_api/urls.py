

from django.urls import path
from .views import (
    receive_agent_data, login_view, dashboard, logout_view, agent_detail, issue_analysis,
    root_cause_detail, sql_detail, agent_time_drilldown, notifications_view, status_breakdown,
    export_agent_csv, export_agent_pdf, generate_rca_report,
    sqlserver_dashboard, sqlserver_agent_detail
)

urlpatterns = [
    path('', login_view, name='login'),
    path('dashboard/', dashboard, name='dashboard'),
    path('sqlserver/dashboard/', sqlserver_dashboard, name='sqlserver_dashboard'),
    path('sqlserver/agent/<str:agent_name>/', sqlserver_agent_detail, name='sqlserver_agent_detail'),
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
]
