"""SIRA Security Operations Console — local prototype, SQLite-only effects."""
import os
for k in ('LANGSMITH_TRACING','LANGCHAIN_TRACING_V2','LANGSMITH_TRACING_V2'):
    os.environ[k]='false'
import json
import time
import base64
from html import escape
from datetime import datetime,timezone
from pathlib import Path
import pandas as pd
import streamlit as st
from ui.console_auth import AuthStore
from ui.dashboard_data import effective_status,summarize
from ui.overview import recorded_risks,fresh_incident_id

ROOT=Path(__file__).resolve().parent
AUTH=AuthStore(ROOT/'storage/console_auth.db')
st.set_page_config(page_title='SIRA | Security Operations',page_icon=str(ROOT/'assets/sira_mark.png'),layout='wide',initial_sidebar_state='collapsed')
st.markdown('''<style>
.stApp {background:#FFFFFF;color:#172B42;}
.block-container {max-width:1500px;padding-top:3.25rem!important;padding-bottom:2.5rem;}
[data-testid="stSidebar"], [data-testid="stSidebarCollapsedControl"], [data-testid="stAppDeployButton"], .stAppDeployButton {display:none!important;}
[data-testid="stHeader"] {display:none!important;}
[data-testid="stToolbar"] {display:none!important;}
h1,h2,h3 {color:#172B42;letter-spacing:-.035em;font-weight:680;}
h1 {font-size:2.05rem!important;} h2 {font-size:1.25rem!important;} h3 {font-size:1.04rem!important;}
[data-testid="stMetric"] {border:1px solid #DDE6EA;border-top:3px solid #126E78;border-radius:10px;padding:15px 17px;background:white;min-height:108px;}
[data-testid="stMetricValue"] {font-weight:700;letter-spacing:-.04em;color:#172B42;}
[data-testid="stVerticalBlockBorderWrapper"] {border-radius:12px;}
[data-testid="stDataFrame"] {border-radius:8px;}
.stButton button,.stFormSubmitButton button {border-radius:7px;font-weight:600;}
.st-key-nav [role="radiogroup"] {gap:5px;flex-wrap:wrap;border-bottom:1px solid #DDE6EA;padding-bottom:9px;}
.st-key-nav [role="radiogroup"] label {padding:8px 13px;border-radius:6px;white-space:nowrap;color:#172B42;}
.st-key-nav [role="radiogroup"] label:has(input:checked) {background:#E7F4F3;color:#126E78;font-weight:700;}
.st-key-nav [role="radiogroup"] label > div:first-child {display:none;}
.sira-brand {display:flex;align-items:center;gap:13px;margin:0 0 10px;padding:4px 0;min-height:62px;overflow:visible;}
.sira-mark {width:56px;height:56px;flex:0 0 56px;object-fit:contain;display:block;}
.sira-identity {min-height:62px;display:flex;flex-direction:column;justify-content:center;gap:3px;line-height:1.45;padding:4px 0;overflow:visible;}
.sira-identity strong {font-size:15px;color:#172B42;}
.sira-identity span {font-size:13px;color:#52687C;}
.sira-name {font-size:27px;font-weight:850;letter-spacing:.11em;line-height:1.25;color:#172B42;}
.sira-tag {font-size:11px;font-weight:600;letter-spacing:.055em;color:#52687C;line-height:1.45;}
.sira-login {background:#172B42;color:white;padding:36px;border-radius:18px;min-height:340px;display:flex;flex-direction:column;justify-content:center;}
.sira-login strong {font-size:31px;line-height:1.17;letter-spacing:-.03em;}
.sira-login p {font-size:15px;line-height:1.7;color:#D5E7EA;margin:18px 0 0;}
[data-testid="stText"] pre {white-space:pre-wrap;overflow-wrap:anywhere;font-family:inherit;}
.sira-section {height:1px;background:#DDE6EA;margin:12px 0;}
</style>''',unsafe_allow_html=True)
S=st.session_state
ROLE_NAMES={'SOC_ANALYST':'Analyste SOC','SECURITY_ADMIN':'Administrateur sécurité','AUDITOR':'Auditeur'}
STATUS={'PENDING':'En attente','APPROVED':'Approuvée','REJECTED':'Refusée','EXPIRED':'Expirée','EXPIRED (not yet persisted)':'Expirée','CONSUMED':'Consommée','EXECUTED':'Exécutée','ROLLED_BACK':'Restaurée','CONFLICT':'Conflit','WAITING_HUMAN':'En attente de revue','COMPLETED':'Analyse terminée','FAILED':'Analyse échouée'}
LABELS={'SSH_BRUTE_FORCE':'Échecs SSH répétés','NETWORK_RECONNAISSANCE':'Reconnaissance réseau','SUSPICIOUS_OUTBOUND':'Communication sortante suspecte','PRIVILEGED_ACCOUNT_ANOMALY':'Anomalie de compte privilégié','UNTRUSTED_LOG_CONTENT':'Contenu non fiable'}
PAGES={'SOC_ANALYST':['Vue d’ensemble','Investigation','Supervision HITL','Ressources & rollback','Audit & traçabilité'], 'SECURITY_ADMIN':['Vue d’ensemble','Ressources & rollback','Audit & traçabilité','Administration'], 'AUDITOR':['Vue d’ensemble','Audit & traçabilité']}
MARK=base64.b64encode((ROOT/'assets/sira_mark.png').read_bytes()).decode('ascii')
BRAND=f'<div class="sira-brand"><img class="sira-mark" src="data:image/png;base64,{MARK}" alt="SIRA"><div><div class="sira-name">SIRA</div><div class="sira-tag">SECURE INTELLIGENT RESPONSE AGENT</div></div></div>'

def flash(kind,text): S['notice']=(kind,text)
def fail(exc):
    if type(exc).__name__ == 'ReviewMismatch':
        return 'La proposition examinée ne correspond plus à la demande enregistrée. Actualisez la revue avant toute décision.'
    # Only controlled exception category, no passwords, raw model data or tracebacks.
    return 'Opération non confirmée ('+type(exc).__name__+'). Vérifiez les données, le statut et le journal.'
def clear_session():
    for k in list(S.keys()): del S[k]
def label_status(s): return STATUS.get(s,s or '—')
def utc(t): return datetime.fromtimestamp(t,timezone.utc).strftime('%d/%m/%Y %H:%M:%S UTC') if t is not None else '—'
def pretty_time(t):
    try: return datetime.fromisoformat(t).astimezone(timezone.utc).strftime('%d/%m/%Y %H:%M:%S')
    except (TypeError,ValueError): return '—'
def table(rows,**kwargs):
    if rows:
        frame=pd.DataFrame(rows)
        if "Risque" in frame.columns: frame["Risque"]=pd.to_numeric(frame["Risque"],errors="coerce")
        st.dataframe(frame,hide_index=True,use_container_width=True,**kwargs)
    else: st.caption('Aucun résultat.')
def page_title(name,subtitle=None):
    st.title(name)
    if subtitle: st.caption(subtitle)
def role_label(p): return ROLE_NAMES[p.role]

if not AUTH.path.is_file():
    st.markdown(BRAND,unsafe_allow_html=True)
    st.warning('Les comptes doivent être initialisés avant la première connexion.')
    st.code('python -m scripts.setup_console',language='powershell'); st.stop()

p=S.get('principal')
if p is not None:
    try: AUTH.require(p)
    except Exception: clear_session(); p=None
if p is None:
    st.markdown(BRAND,unsafe_allow_html=True)
    st.write('')
    a,b=st.columns([1.15,1],gap='large')
    with a:
        st.markdown('<div class="sira-login"><strong>Security operations<br>console</strong><p>Investigation assistée par IA, décisions contrôlées et réponse aux incidents traçable.</p></div>',unsafe_allow_html=True)
    with b:
        with st.container(border=True):
            st.subheader('Connexion')
            st.caption('Identifiez-vous pour accéder à SIRA.')
            if 'login_notice' in S: st.success(S.pop('login_notice'))
            with st.form('login',clear_on_submit=True):
                username=st.text_input('Identifiant',max_chars=64)
                password=st.text_input('Mot de passe',type='password',max_chars=128)
                submitted=st.form_submit_button('Se connecter',type='primary',use_container_width=True)
            if submitted:
                try: principal=AUTH.login(username,password)
                except Exception: principal=None
                if principal is None: st.error('Identifiants invalides ou compte temporairement verrouillé.')
                else:
                    clear_session(); S['principal']=principal; st.rerun()
    st.stop()

@st.cache_resource(show_spinner=False)
def get_service():
    from ui.console_service import ConsoleService
    return ConsoleService(ROOT)

head,identity,logout=st.columns([3.4,1.5,.8],vertical_alignment='center')
with head: st.markdown(BRAND,unsafe_allow_html=True)
with identity:
    st.markdown(f'<div class="sira-identity"><strong>{escape(p.username)}</strong><span>{escape(role_label(p))}</span></div>',unsafe_allow_html=True)
with logout:
    if st.button('Déconnexion',use_container_width=True):
        try: AUTH.logout(p)
        except PermissionError: pass
        clear_session(); st.rerun()
page=st.radio('Navigation',PAGES[p.role]+['Mon compte'],horizontal=True,label_visibility='collapsed',key='nav')
if 'notice' in S:
    kind,msg=S.pop('notice'); getattr(st,kind)(msg)
if page=='Mon compte':
    page_title('Mon compte','Gestion de vos identifiants personnels.')
    st.write('Compte : '+p.username)
    st.caption(role_label(p))
    with st.container(border=True):
        st.subheader('Modifier mon mot de passe')
        with st.form('change_own_password',clear_on_submit=True):
            current=st.text_input('Mot de passe actuel',type='password',max_chars=128)
            new=st.text_input('Nouveau mot de passe (12 caractères minimum)',type='password',max_chars=128)
            confirm=st.text_input('Confirmation du nouveau mot de passe',type='password',max_chars=128)
            submit=st.form_submit_button('Modifier mon mot de passe',type='primary')
        if submit:
            if new!=confirm:
                st.error('Les mots de passe ne correspondent pas.')
            else:
                try:
                    AUTH.change_password(p,current,new)
                except (PermissionError,ValueError) as exc:
                    st.error(str(exc))
                except Exception as exc:
                    st.error(fail(exc))
                else:
                    clear_session()
                    S['login_notice']='Mot de passe modifié. Reconnectez-vous avec le nouveau mot de passe.'
                    st.rerun()
    st.stop()
try:
    service=get_service(); snap=service.snapshot(p)
except Exception as exc:
    st.error('Console indisponible. '+fail(exc))
    # Allow authenticated audit reading if startup refused a damaged operational DB.
    if page=='Audit & traçabilité':
        try:
            from ui.dashboard_data import read_snapshot
            AUTH.require(p,'SOC_ANALYST','SECURITY_ADMIN','AUDITOR')
            old=read_snapshot(ROOT/'storage/sira_console.db'); st.json(old['integrity']); st.json(old['operational']); st.json(old['events'])
        except Exception: st.caption('Journal indisponible.')
    st.stop()
trusted=snap['integrity']['valid'] is True and snap['operational']['valid'] is True
if not trusted: st.error('Intégrité du journal ou cohérence opérationnelle invalide. Opérations désactivées.')
refs=service.refs; stats=summarize(snap); analyst=p.role=='SOC_ANALYST'
records={r['request_id']:r for r in snap['approvals']}
risks=recorded_risks(snap['events'],integrity_valid=trusted)

def risk_rows():
    counts={}
    for r in service.runs(p): counts[r['incident_id']]=counts.get(r['incident_id'],0)+1
    rows=[]
    for iid,inc in list(refs.incidents.items()):
        risk=risks.get(iid)
        rows.append({'Incident':iid,'Type':LABELS.get(inc.incident_type,inc.incident_type),
                     'Risque':risk['score'] if risk else None,
                     'Sévérité':risk['severity'].upper() if risk else '—',
                     'Évaluation':'Évalué' if risk else 'Non évalué',
                     'Actifs':', '.join(inc.asset_ids),'Analyses':counts.get(iid,0)})
    return sorted(rows,key=lambda r:(r['Risque'] is None,-(r['Risque'] or 0),r['Incident']))

def run_selector(runs,key):
    choices={r['id']:r for r in runs}
    if not choices: return None
    if S.get(key) not in choices: S[key]=S.get('last_run') if S.get('last_run') in choices else next(iter(choices))
    return st.selectbox('Analyse',list(choices),format_func=lambda x:f"{choices[x]['incident_id']} · {pretty_time(choices[x]['timestamp'])} UTC · {x[:8]}",key=key)

def show_analysis(state):
    if not state: st.warning('Analyse interrompue ou checkpoint indisponible.'); return
    r=state.get('risk',{}); a=state.get('analysis',{}); cols=st.columns(4)
    cols[0].metric('Risque incident',f"{r.get('score','—')}/100")
    cols[1].metric('Sévérité',str(r.get('severity','—')).upper())
    cols[2].metric('Appels IA',f"{state.get('llm_calls',0)}/2")
    cols[3].metric('Lectures',f"{state.get('tool_attempts',0)}/5")
    st.caption(label_status(state.get('status')))
    if state.get('status')=='FAILED': st.error('Analyse non aboutie. Aucune exécution automatique.')
    elif state.get('status')=='WAITING_HUMAN': st.info('Revue requise dans Supervision HITL.')
    if a:
        with st.container(border=True):
            st.subheader('Analyse IA')
            st.text(a.get('summary',''))
            c,d=st.columns(2); c.metric('Compromission',{'not_confirmed':'Non confirmée','suspected':'Suspectée','confirmed':'Confirmée'}.get(a.get('compromise_status'),'—')); d.metric('Confiance déclarée',f"{a.get('confidence','—')}/100")
            st.caption('Incertitudes'); st.text('\n'.join(a.get('uncertainties',[])))
    with st.expander('Facteurs du risque'):
        st.json(r.get('factors',{})); st.text(r.get('explanation',''))
    st.subheader('Décisions du Policy Engine')
    table([{'Action':d['proposal']['action_name'],'Niveau':d['level'],'Décision':d['decision'],'Règle':d['rule_id'],'Risque action':d.get('action_risk'),'Résultat':{'FOLLOWUP_NOT_EXECUTED':'Lecture complémentaire suggérée'}.get(d.get('disposition'),d.get('disposition')),'Motif':d.get('reason')} for d in state.get('decisions',[])])
    for i,d in enumerate(state.get('decisions',[])):
        with st.expander(f"{d['proposal']['action_name']} · {d['level']} · {i+1}"):
            st.json(d['proposal']['parameters']); st.text(d['proposal']['rationale']); st.json(d['proposal']['evidence_ids'])
    st.caption('Les lectures complémentaires suggérées après la synthèse ne sont pas exécutées par le workflow.')
    with st.expander('Observations des outils',expanded=False): st.json(state.get('observations',[]))
    with st.expander('Trace du workflow'): st.text(' → '.join(state.get('trace',[])))

if page=='Vue d’ensemble':
    page_title('Vue d’ensemble','Priorisation des incidents et suivi des opérations.')
    c=st.columns(4)
    c[0].metric('Incidents',len(refs.incidents)); c[1].metric('Analyses',stats['runs']); c[2].metric('Revue en attente',stats['pending']); c[3].metric('Actions exécutées',stats['executed'])
    rows=risk_rows(); left,right=st.columns([1.55,1],gap='medium')
    with left:
        with st.container(border=True):
            st.subheader('Incidents et priorités'); table(rows,column_config={'Risque':st.column_config.ProgressColumn('Risque /100',min_value=0,max_value=100,format='%d')})
            st.caption('Risque issu de la dernière analyse valide enregistrée. Les dossiers non évalués restent sans score.')
    with right:
        with st.container(border=True):
            st.subheader('Distribution des risques')
            evaluated=[r for r in rows if r['Risque'] is not None]
            if evaluated: st.bar_chart(pd.DataFrame(evaluated).set_index('Incident')['Risque'],color='#126E78')
            else: st.caption('Aucun incident évalué.')
    left,right=st.columns(2)
    with left:
        with st.container(border=True):
            st.subheader('Décisions du Policy Engine')
            if stats['decisions']: st.bar_chart(pd.DataFrame({'Nombre':stats['decisions']}),color='#126E78')
            else: st.caption('Aucune décision enregistrée.')
    with right:
        with st.container(border=True):
            st.subheader('Activité récente'); table([{'Date UTC':pretty_time(e['timestamp']),'Événement':e['type'],'Incident':e['details'].get('incident_id','—')} for e in reversed(snap['events'][-8:])])

elif page=='Investigation' and analyst:
    page_title('Investigation','Enregistrement, analyse et traitement des incidents.')
    if S.get('select_imported') in refs.incidents:
        S['selected_incident']=S.pop('select_imported')
    a,b=st.columns([1.2,1])
    with a:
        with st.container(border=True):
            st.subheader('Incident à analyser')
            iid=st.selectbox('Incident',list(refs.incidents),format_func=lambda x:f'{x} — {LABELS.get(refs.incidents[x].incident_type,refs.incidents[x].incident_type)}',key='selected_incident')
            inc=refs.incidents[iid].model_dump(); risk=risks.get(iid)
            c,d=st.columns(2); c.metric('Risque évalué',f"{risk['score']}/100" if risk else '—'); d.metric('Sévérité signalée',inc['observed_severity'].upper())
            st.text('Actifs : '+', '.join(inc['asset_ids'])); st.text('Source : '+inc['source'])
            if st.button('Lancer l’analyse',type='primary',use_container_width=True,disabled=not trusted):
                try:
                    with st.spinner('Analyse et contrôle des propositions…'):
                        thread,state=service.start(p,iid)
                    S['last_run']=thread; S['invest_run']=thread; S['hitl_run']=thread; flash('success' if state.get('status')=='COMPLETED' else 'info' if state.get('status')=='WAITING_HUMAN' else 'error',label_status(state.get('status')))
                except (Exception,KeyboardInterrupt) as exc: flash('error',fail(exc))
                st.rerun()
    with b:
        with st.container(border=True):
            st.subheader('Importer un incident')
            with st.form('import_incident',clear_on_submit=True):
                uploaded=st.file_uploader('Fichier JSON',type=['json'],accept_multiple_files=False)
                submit=st.form_submit_button('Enregistrer',use_container_width=True,disabled=not trusted)
            if submit:
                if uploaded is None: st.error('Sélectionnez un fichier JSON.')
                else:
                    try:
                        new_id=service.import_incident(p,uploaded.getvalue()); S['select_imported']=new_id; S.pop('sample_incident_id',None); flash('success',f'{new_id} enregistré.'); st.rerun()
                    except Exception as exc: st.error(f'Import refusé : {type(exc).__name__}. Vérifiez le schéma, les références, la taille et l’unicité de l’identifiant.')
            sample=refs.incidents[next(iter(refs.incidents))].model_dump()
            if not S.get('sample_incident_id') or S['sample_incident_id'] in refs.incidents:
                S['sample_incident_id']=fresh_incident_id(refs.incidents)
            sample['incident_id']=S['sample_incident_id']
            st.download_button('Télécharger un modèle JSON',json.dumps(sample,ensure_ascii=False,indent=2),'incident_modele.json','application/json')
    with st.expander('Preuves et contexte',expanded=True):
        table([{'Événement':e['event_id'],'Observation':e['message']} for e in inc['logs']]); st.json(inc['metrics'])
    st.subheader('Historique des analyses')
    runs=service.runs(p); run=run_selector(runs,'invest_run')
    if run: show_analysis(service.run_state(p,run))
    else: st.caption('Aucune analyse enregistrée.')

elif page=='Supervision HITL' and analyst:
    page_title('Supervision HITL','Revue des propositions et autorisations de réponse.')
    c=st.columns(5); c[0].metric('En attente',stats['pending']); c[1].metric('Approuvées',sum(effective_status(r)=='APPROVED' for r in records.values())); c[2].metric('Consommées',sum(r['status']=='CONSUMED' for r in records.values())); c[3].metric('Refusées',sum(r['status']=='REJECTED' for r in records.values())); c[4].metric('Expirées',sum(effective_status(r).startswith('EXPIRED') for r in records.values()))
    if st.button('Actualiser les statuts'): st.rerun()
    runs=service.runs(p); selected=run_selector(runs,'hitl_run')
    state=service.run_state(p,selected) if selected else {}
    requests=state.get('requests',[])
    if state.get('status')=='WAITING_HUMAN' and requests:
        st.subheader('Demandes de revue')
        try:
            review_rows = service.review_items(p,selected)
        except Exception as exc:
            st.error('Revue indisponible : '+fail(exc))
            review_rows = None
        if review_rows is not None:
            pending=[r for r in review_rows if effective_status(r)=='PENDING']
            if not pending:
                st.warning('Aucune demande encore en attente de décision. Actualisez le workflow pour constater son état final.')
                if st.button('Clôturer la revue',disabled=not trusted):
                    try: service.settle_expired(p,selected); flash('info','Revue actualisée. Consultez les statuts enregistrés.')
                    except Exception as exc: flash('error',fail(exc))
                    st.rerun()
            else:
                # Streamlit reruns on submit. Bind the form and widget keys to
                # the rendered review, so old inputs cannot select a new view.
                from core.approval_manager import digest
                view_key = digest([selected, [(r['request_id'],r['binding'],r['proposal']) for r in review_rows]])
                with st.form('review_'+view_key):
                    decisions={}; valid=True
                    for rec in review_rows:
                        rid=rec['request_id']; proposal=rec['proposal']; widget_key=view_key+'_'+rid
                        with st.container(border=True):
                            st.subheader(proposal['action_name']); st.caption(f"L2 · {rec['incident_id']} · Risque action {rec.get('action_risk')}/100")
                            table([{'Paramètre':k,'Valeur':str(v)} for k,v in proposal['parameters'].items()]); st.text(proposal['rationale']); st.text('Preuves : '+', '.join(proposal['evidence_ids']))
                            st.caption(f"{label_status(effective_status(rec))} · Échéance : {utc(rec['expires_at'])} · {max(0,int(rec['expires_at']-time.time()))} s restantes au dernier rafraîchissement")
                            with st.expander('Référence de contrôle'):
                                st.caption('Empreinte de la proposition examinée'); st.code(rec['binding'],language=None); st.code(rid,language=None)
                            if effective_status(rec)=='PENDING':
                                choice=st.radio('Décision',['Approuver','Refuser'],index=None,horizontal=True,key='dec_'+widget_key)
                                why=st.text_area('Justification',max_chars=500,key='why_'+widget_key)
                                valid=valid and choice is not None and bool(why.strip())
                                decisions[rid]={'decision':'approve' if choice=='Approuver' else 'reject','justification':why.strip(),'binding':rec['binding']}
                            else:
                                decisions[rid]={'decision':'reject','justification':'Statut terminal constaté ; aucune nouvelle décision humaine.','binding':rec['binding']}
                    submit=st.form_submit_button('Enregistrer la revue',type='primary',disabled=not trusted,use_container_width=True)
                if submit:
                    if not valid: st.error('Une décision et une justification sont requises pour chaque demande active.')
                    else:
                        try:
                            final=service.review(p,selected,decisions); statuses=[a['status'] for a in final.get('approvals',[])]; flash('success' if statuses and all(s=='APPROVED' for s in statuses) else 'info','Revue enregistrée : '+', '.join(label_status(s) for s in statuses)+'.')
                        except Exception as exc: flash('error',fail(exc))
                        st.rerun()
    st.subheader('Autorisations disponibles pour exécution')
    grants={a['request_id'] for a in state.get('approvals',[]) if a['status']=='APPROVED'} if state.get('status')=='COMPLETED' else set()
    eligible=[r for r in records.values() if r['request_id'] in grants and effective_status(r)=='APPROVED']
    if not eligible: st.caption('Aucune autorisation valide pour cette analyse.')
    for r in eligible:
        rid=r['request_id']; proposal=json.loads(r['proposal_json'])
        with st.container(border=True):
            st.subheader(proposal['action_name']); st.caption('Approuvée · échéance '+utc(r['expires_at'])); st.json(proposal['parameters'])
            with st.form('execute_'+rid):
                confirmed=st.checkbox('Confirmer l’exécution sur les ressources de test.')
                go=st.form_submit_button('Exécuter',type='primary',disabled=not trusted)
            if go:
                if not confirmed: st.error('Confirmation requise.')
                else:
                    try:
                        result=service.execute(p,selected,rid); flash('success','Exécution enregistrée : '+result['resource_id']+'. Consultez Ressources & rollback.')
                    except Exception as exc: flash('error',fail(exc))
                    st.rerun()
    st.subheader('Registre des demandes')
    reviewers = {e['details']['request_id']: e['details'].get('operator') for e in snap['events'] if e['type'] in {'APPROVAL_GRANTED','APPROVAL_REJECTED'} and e['details'].get('request_id')} if snap['integrity']['valid'] else {}
    table([{'Incident':r['incident_id'],'Action':json.loads(r['proposal_json'])['action_name'],'Statut':label_status(effective_status(r)),'Expiration':utc(r['expires_at']),'Opérateur de revue':reviewers.get(r['request_id']) or '—','Acteur technique':r.get('approver_id') or '—','ID':r['request_id']} for r in records.values()])

elif page=='Ressources & rollback':
    page_title('Ressources & rollback')
    counts={k:sum(r['kind']==k for r in snap['resources']) for k in ('asset','account','ioc')}
    c=st.columns(4); c[0].metric('Actifs',counts['asset']); c[1].metric('Comptes',counts['account']); c[2].metric('IOC',counts['ioc']); c[3].metric('Restaurations',stats['restored'])
    if analyst and st.button('Traiter les expirations',disabled=not trusted):
        try: result=service.sweep(p); flash('success',f'{len(result)} opération(s) traitée(s).')
        except Exception as exc: flash('error',fail(exc))
        st.rerun()
    def state_text(r):
        s=r['state']
        if 'connected' in s: return 'Connecté' if s['connected'] else 'Isolé'
        if 'enabled' in s: return 'Actif' if s['enabled'] else 'Désactivé'
        if 'blocked' in s: return 'Bloqué' if s['blocked'] else 'Non bloqué'
        return json.dumps(s,ensure_ascii=False)
    kind=st.radio('Ressources',['Toutes','Actifs','Comptes','IOC'],horizontal=True)
    kinds={'Actifs':'asset','Comptes':'account','IOC':'ioc'}
    table([{'Type':r['kind'],'Ressource':r['resource_id'],'État':state_text(r),'Version':r['version']} for r in snap['resources'] if kind=='Toutes' or r['kind']==kinds[kind]])
    st.subheader('Historique des opérations')
    table([{'Incident':r['incident_id'],'Action':r['action_name'],'Ressource':r['resource_id'],'Statut':label_status(r['status']),'Version':r['after_version']} for r in snap['executions']])
    for r in snap['executions']:
        eid=r['execution_id']
        with st.expander(f"{r['resource_id']} · {r['action_name']} · {label_status(r['status'])}"):
            a,b=st.columns(2)
            with a: st.caption('Avant'); st.json(r['before_state'])
            with b: st.caption('Après'); st.json(r['after_state'])
            st.caption('Expiration : '+utc(r['expires_at'])); st.code(eid,language=None)
            if analyst and r['status']=='EXECUTED':
                with st.form('restore_'+eid):
                    why=st.text_area('Justification de restauration',max_chars=500)
                    confirm=st.checkbox('Confirmer la restauration')
                    submitted=st.form_submit_button('Restaurer l’état initial',type='primary',disabled=not trusted)
                if submitted:
                    if not why.strip() or not confirm: st.error('Justification et confirmation requises.')
                    else:
                        try:
                            out=service.restore(p,eid,why.strip()); flash('success' if out['status']=='ROLLED_BACK' else 'warning',label_status(out['status']))
                        except Exception as exc: flash('error',fail(exc))
                        st.rerun()

elif page=='Audit & traçabilité':
    page_title('Audit & traçabilité','Journal des décisions et opérations.')
    integ=snap['integrity']; op=snap['operational']; a,b,c,d,e=st.columns(5)
    a.metric('Chaîne SHA-256','Valide' if integ['valid'] else 'Invalide'); b.metric('Événements',integ['count']); c.metric('Exécutions',stats['executed']); d.metric('Rollbacks',stats['restored']); e.metric('Cohérence opérationnelle','Valide' if op['valid'] else 'Invalide')
    if st.button('Vérifier l’intégrité'): st.rerun()
    with st.expander('Contrôle de cohérence opérationnelle'):
        st.json(op)
        if op.get('legacy_baseline'): st.caption('Historique initial comparé à l’inventaire de référence d’origine.')
    with st.expander('Empreinte de référence et vérification d’ancre'):
        st.code(integ.get('head') or '—',language=None)
        anchor_file=st.file_uploader('Ancre JSON',type=['json'],key='anchor_upload')
        if st.button('Comparer à l’ancre',disabled=anchor_file is None):
            try:
                raw=anchor_file.getvalue()
                if len(raw)>1024: raise ValueError()
                anchor=json.loads(raw)
                if set(anchor)!={'count','head'} or type(anchor['count']) is not int or anchor['count']<0 or not isinstance(anchor['head'],str) or len(anchor['head'])!=64: raise ValueError()
                verified=service.snapshot(p,anchor)['integrity']; st.success('Ancre retrouvée dans la chaîne.') if verified['valid'] and verified['anchor_match'] else st.error('Ancre non concordante ou journal invalide.')
            except Exception: st.error('Ancre invalide ou indisponible.')
        if integ['valid']: st.download_button('Exporter l’ancre',json.dumps({'count':integ['count'],'head':integ['head']},indent=2),'sira_anchor.json','application/json')
    a,b,c,d=st.columns(4)
    with a: types=st.multiselect('Événements',sorted({e['type'] for e in snap['events']}),placeholder='Tous les événements')
    with b: actors=st.multiselect('Acteurs techniques',sorted({e['actor'] for e in snap['events']}),placeholder='Tous les acteurs')
    with c: operators=st.multiselect('Opérateurs',sorted({e['details']['operator'] for e in snap['events'] if e['details'].get('operator')}),placeholder='Tous les opérateurs')
    with d: search=st.text_input('Incident / recherche',max_chars=128)
    filtered=[e for e in reversed(snap['events']) if (not types or e['type'] in types) and (not actors or e['actor'] in actors) and (not operators or e['details'].get('operator') in operators) and (not search or search.lower() in json.dumps(e,ensure_ascii=False).lower())]
    table([{'Séquence':e['seq'],'Date UTC':pretty_time(e['timestamp']),'Événement':e['type'],'Acteur technique':e['actor'],'Opérateur':e['details'].get('operator') or '—','Incident':e['details'].get('incident_id','—')} for e in filtered])
    st.caption('— : opération automatique ou identité humaine non enregistrée dans les traces historiques.')
    if filtered:
        seq=st.selectbox('Détail de l’événement',[e['seq'] for e in filtered]); event=next(e for e in filtered if e['seq']==seq)
        with st.container(border=True):
            st.subheader(event['type']); st.json(event['details']); st.caption('Empreinte'); st.code(event['hash'],language=None); st.caption('Empreinte précédente'); st.code(event['prev_hash'],language=None)
        st.download_button('Exporter le journal filtré',json.dumps(filtered,ensure_ascii=False,indent=2),'sira_audit.json','application/json')

    with st.expander('Journal des accès et comptes'):
        st.caption('Journal d’authentification distinct du chaînage opérationnel SHA-256.')
        table([{'Date UTC':utc(e['timestamp']),'Compte':e['username'],'Événement':e['event']} for e in AUTH.events(p)])

elif page=='Administration' and p.role=='SECURITY_ADMIN':
    page_title('Administration','Comptes, politiques et configuration de sécurité.')
    st.subheader('Comptes et rôles'); table(AUTH.accounts(p))
    st.caption('Chaque utilisateur gère son propre mot de passe dans Mon compte. La récupération des comptes est hors du périmètre de cette console.')
    st.subheader('Politique de sécurité')
    c=st.columns(3); c[0].metric('Validité des demandes',f"{refs.settings['security']['approval_timeout_seconds']//60} min"); c[1].metric('Blocage maximal',f"{refs.settings['security']['max_block_duration_minutes']} min"); c[2].metric('Décision par défaut',refs.policies['default_decision'])
    with st.expander('Permissions et règles contextuelles'): st.json(refs.policies)
    st.subheader('Catalogue des capacités'); table([{'ID':a.id,'Action':a.name,'Niveau':a.level,'Mode':a.mode,'Réversible':a.reversible} for a in refs.actions.values()])
    with st.expander('Configuration opérationnelle'): st.json(refs.settings['security']); st.json(refs.settings['llm'])

# Minimal context, without development-phase language; honest demo disclosure.
st.markdown('<div class="sira-section"></div>',unsafe_allow_html=True)
st.caption('SIRA · Prototype local · Ressources de test')
