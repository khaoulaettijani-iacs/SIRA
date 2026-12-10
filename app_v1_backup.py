"""SIRA / local analyst console. All operational effects are fictional SQLite records."""
import os
os.environ['LANGSMITH_TRACING'] = 'false'
os.environ['LANGCHAIN_TRACING_V2'] = 'false'
os.environ['LANGSMITH_TRACING_V2'] = 'false'

import json
import time
from pathlib import Path
from datetime import datetime, timezone
from uuid import uuid4
import pandas as pd
import streamlit as st
from core.reference_data import ReferenceData
from core.risk_assessment import RiskAssessment
from core.phase5_agent import PersistentSIRAAgent
from scripts.validate_phase5 import DemoModel
from ui.dashboard_data import read_snapshot, summarize, effective_status

ROOT = Path(__file__).resolve().parent
st.set_page_config(page_title='SIRA | Security Operations', page_icon='🛡️', layout='wide', initial_sidebar_state='expanded')
st.markdown('''<style>
.stApp {background:#f5f7fa;color:#172b42;}
[data-testid="stSidebar"] {background:#ffffff;border-right:1px solid #e1e7ee;}
.block-container {max-width:1480px;padding-top:2rem;padding-bottom:3rem;}
[data-testid="stMetric"] {background:white;border:1px solid #dfe6ed;border-radius:12px;padding:17px 19px;min-height:105px;}
[data-testid="stMetricValue"] {font-weight:650;letter-spacing:-.035em;}
[data-testid="stVerticalBlockBorderWrapper"] {background:white;border-radius:12px;}
h1,h2,h3 {letter-spacing:-.025em;color:#172b42;}
.sira-brand {font-size:29px;font-weight:800;letter-spacing:.13em;color:#126e78;margin:5px 0;}
.sira-eyebrow {font-size:11px;font-weight:700;letter-spacing:.13em;color:#537185;text-transform:uppercase;}
.sira-top {border-bottom:1px solid #dce4ec;padding:5px 0 13px;margin-bottom:18px;}
.sira-sub {font-size:14px;color:#52687c;}
[data-testid="stDataFrame"] {border-radius:9px;}
</style>''', unsafe_allow_html=True)

PAGES = ['Vue d’ensemble','Investigation','Supervision HITL','Ressources & rollback','Audit & traçabilité','Assurance & preuves']
LABELS = {'INC-001':'Échecs SSH répétés','INC-002':'Reconnaissance réseau','INC-003':'Communication sortante suspecte','INC-004':'Compte privilégié','INC-005':'Contenu non fiable'}
EMPTY = dict(resources=[], approvals=[], executions=[], events=[], integrity={'valid':None,'count':0,'head':None,'anchor_match':None})

for key,value in {'runtime':None,'run_state':None,'thread_id':None,'workspace_mode':None,'notice':None,'elapsed':None}.items():
    if key not in st.session_state: st.session_state[key]=value
S=st.session_state


def safe_error(exc):
    # No raw tracebacks or untrusted HTML in the UI.
    return f'Opération non confirmée ({type(exc).__name__}). Consulter le journal et vérifier le backend.'


def notify(kind,message):
    S.notice=(kind,message)


def utc(value):
    return datetime.fromtimestamp(value,timezone.utc).strftime('%d/%m/%Y %H:%M:%S UTC') if value is not None else '—'


def table(rows, columns=None):
    if rows:
        st.dataframe(pd.DataFrame(rows, columns=columns), hide_index=True, use_container_width=True)
    else:
        st.caption('Aucun enregistrement dans ce périmètre.')


def title(eyebrow,name,subtitle):
    st.caption(eyebrow.upper())
    st.title(name)
    st.caption(subtitle)


def snapshot():
    return read_snapshot(S.runtime.db.path) if S.runtime else EMPTY


def show_state(s):
    if not s: return
    risk=s.get('risk',{}); analysis=s.get('analysis',{})
    cols=st.columns(4)
    cols[0].metric('Risque déterministe',f"{risk.get('score','—')}/100")
    cols[1].metric('Sévérité',str(risk.get('severity','—')).upper())
    cols[2].metric('Appels modèle',f"{s.get('llm_calls',0)}/2")
    cols[3].metric('Tentatives de lecture',f"{s.get('tool_attempts',0)}/5")
    st.caption(f"Workflow : {s.get('status')} · Durée initiale : {S.elapsed if S.elapsed is not None else '—'} s · Demandes écartées : {s.get('dropped_calls',0)}")
    if s.get('status')=='FAILED': st.error(s.get('error','Analyse interrompue.'))
    if s.get('status')=='WAITING_HUMAN': st.warning('En attente de revue humaine. Aucune modification n’est déclenchée par cette analyse.')
    if risk:
        with st.expander('Facteurs du risque déterministe'):
            st.write(risk.get('explanation','')); st.json(risk.get('factors',{}))
    if analysis:
        with st.container(border=True):
            st.subheader('Analyse structurée')
            st.caption('Sortie du modèle — consultative, non fiable par défaut')
            st.text(analysis.get('summary',''))
            st.write('Compromission :',analysis.get('compromise_status','—'))
            st.caption('Incertitudes'); st.json(analysis.get('uncertainties',[]))
            st.caption(f"Confiance autodéclarée : {analysis.get('confidence','—')}/100 (non calibrée)")
    st.subheader('Décisions du moteur de politiques')
    table([{'Action':d['proposal']['action_name'],'Niveau':d['level'],'Décision':d['decision'],'Règle':d['rule_id'],'Risque action':d.get('action_risk'),'Disposition':d.get('disposition'),'Motif':d.get('reason')} for d in s.get('decisions',[])])
    with st.expander('Propositions détaillées et références de preuve'):
        st.json(s.get('decisions',[]))
    with st.expander('Observations des outils'):
        st.json(s.get('observations',[]))
    with st.expander('Trace LangGraph et réponse complète'):
        st.write(' → '.join(s.get('trace',[]))); st.json(analysis)


try:
    refs=ReferenceData()
    risk_engine=RiskAssessment(refs)
except Exception as exc:
    st.error('Données ou configuration SIRA indisponibles. '+safe_error(exc)); st.stop()

with st.sidebar:
    st.markdown('<div class="sira-brand">SIRA</div><div class="sira-eyebrow">Security operations console</div>',unsafe_allow_html=True)
    st.caption('Secure Intelligent Response Agent')
    st.divider()
    page=st.radio('Navigation',PAGES,label_visibility='collapsed')
    st.divider()
    st.caption('ESPACE DE SIMULATION')
    mode=st.radio('Source du prochain espace',['LLM local','Scénario déterministe'],key='workspace_choice')
    pending=bool(S.run_state and S.run_state.get('status')=='WAITING_HUMAN')
    if st.button('Créer un nouvel espace', disabled=pending, use_container_width=True):
        try:
            path=ROOT/'storage'/f'dashboard_{uuid4().hex}.db'
            model=DemoModel() if mode=='Scénario déterministe' else None
            agent=PersistentSIRAAgent(refs=ReferenceData(),model=model,db_path=path)
            S.runtime=agent; S.run_state=None; S.thread_id=None; S.elapsed=None; S.workspace_mode=mode
            notify('success','Nouvel espace isolé créé. Les bases précédentes sont conservées.')
        except Exception as exc: notify('error',safe_error(exc))
    if S.runtime:
        st.caption('Actif : '+S.workspace_mode)
        st.code(S.runtime.db.path.name,language=None)
    else: st.caption('Aucun espace opérationnel actif.')
    st.info('Identité locale de démonstration : analyst-demo. Pas d’authentification réelle.')
    st.caption('SQLite fictif uniquement · Serveur local')

st.markdown('<div class="sira-top"><div class="sira-eyebrow">SecOps / AI Governance</div><div class="sira-sub">Environnement de laboratoire · Aucune action sur une infrastructure réelle</div></div>',unsafe_allow_html=True)
if S.notice:
    kind,msg=S.notice; getattr(st,kind)(msg); S.notice=None
try:
    snap=snapshot()
except Exception as exc:
    st.error('Stockage non lisible. '+safe_error(exc)); st.stop()
stats=summarize(snap)
trusted=bool(S.runtime and snap['integrity']['valid'])
if S.runtime and not trusted: st.error('Intégrité du journal invalide : opérations désactivées.')

if page=='Vue d’ensemble':
    title('01 / Command center','Vue d’ensemble','Priorisation des incidents, état de la simulation et activité récente.')
    cols=st.columns(4)
    cols[0].metric('Incidents disponibles',len(refs.incidents))
    cols[1].metric('Analyses (espace actif)',stats['runs'])
    cols[2].metric('Demandes en attente',stats['pending'])
    cols[3].metric('Exécutions simulées',stats['executed'])
    if not S.runtime: st.info('Crée un espace depuis la navigation pour analyser un incident. Les risques ci-dessous sont calculés sur les données de référence.')
    rows=[]
    for iid,inc in refs.incidents.items():
        risk=risk_engine.incident_risk(iid).to_dict()
        rows.append({'Incident':iid,'Type':LABELS.get(iid,inc.incident_type),'Risque':risk['score'],'Sévérité':risk['severity'].upper(),'Actifs':', '.join(inc.asset_ids)})
    left,right=st.columns([1.35,1])
    with left:
        with st.container(border=True):
            st.subheader('File de priorisation')
            df=pd.DataFrame(rows).sort_values('Risque',ascending=False)
            st.dataframe(df,hide_index=True,use_container_width=True,column_config={'Risque':st.column_config.ProgressColumn('Risque /100',min_value=0,max_value=100,format='%d')})
    with right:
        with st.container(border=True):
            st.subheader('Risque par incident')
            st.bar_chart(pd.DataFrame(rows).set_index('Incident')['Risque'],color='#126E78')
    a,b=st.columns([1,1])
    with a:
        with st.container(border=True):
            st.subheader('Décisions de politique')
            if stats['decisions']:
                st.bar_chart(pd.DataFrame({'Décisions':stats['decisions']}),color='#126E78')
            else: st.caption('Aucune décision dans cet espace.')
    with b:
        with st.container(border=True):
            st.subheader('Derniers événements')
            table([{'Séquence':e['seq'],'Événement':e['type'],'Acteur':e['actor']} for e in reversed(snap['events'][-8:])])
    st.caption('Les KPI de cette page concernent uniquement l’espace actif. Les résultats de la phase 6 sont présentés séparément dans Assurance & preuves.')

elif page=='Investigation':
    title('02 / Incident workbench','Investigation','Sélection, contexte, analyse locale et décisions de sécurité.')
    iid=st.selectbox('Incident à analyser',list(refs.incidents),format_func=lambda x:f'{x} — {LABELS.get(x,x)}')
    inc=refs.incidents[iid].model_dump()
    with st.container(border=True):
        left,right=st.columns(2)
        with left:
            st.write('Source :',inc['source']); st.write('Type :',inc['incident_type']); st.write('Actifs :',', '.join(inc['asset_ids']))
        with right:
            st.write('Sévérité observée :',inc['observed_severity']); st.write('IOC :',', '.join(inc['iocs'])); st.write('Comptes :',', '.join(inc['account_ids']) or '—')
        with st.expander('Éléments de preuve et métriques'):
            table(inc['logs']); st.json(inc['metrics'])
    if st.button('Lancer l’analyse sécurisée',type='primary',disabled=not trusted or pending):
        # No implicit resume or retry; never present an old run as the new one.
        S.run_state=None; S.thread_id=None; S.elapsed=None
        start=time.perf_counter()
        try:
            with st.spinner('Analyse en cours — appels au modèle et contrôles de sécurité…'):
                thread,state=S.runtime.start(iid)
            S.thread_id=thread; S.run_state=state; S.elapsed=round(time.perf_counter()-start,2)
        except (Exception, KeyboardInterrupt) as exc:
            S.run_state={'incident_id':iid,'status':'FAILED','error':safe_error(exc)}
            S.elapsed=round(time.perf_counter()-start,2)
        st.rerun()
    if pending: st.warning('Termine la revue HITL de l’analyse en cours avant un nouveau lancement.')
    if S.run_state:
        st.subheader('Dernière analyse : '+S.run_state['incident_id'])
        st.caption('Mode : '+S.workspace_mode)
        show_state(S.run_state)
        if S.run_state.get('status')=='WAITING_HUMAN': st.info('Ouvre Supervision HITL pour décider des demandes.')

elif page=='Supervision HITL':
    title('03 / Human oversight','Supervision HITL','Une recommandation, une approbation et une exécution sont trois étapes distinctes.')
    state=S.run_state or {}
    requests=state.get('requests',[]) if state.get('status')=='WAITING_HUMAN' else []
    records={r['request_id']:r for r in snap['approvals']}
    if requests:
        st.warning('Vérifie les preuves, l’impact métier et la proportionnalité avant toute décision.')
        with st.form('review_'+S.thread_id):
            decisions={}
            for r in requests:
                rid=r['request_id']; p=r['proposal']; stored=records.get(rid)
                st.subheader(p['action_name'])
                st.caption(f"L2 · Risque action : {r.get('action_risk')} · {rid}")
                st.json(p['parameters']); st.text(p['rationale']); st.write('Preuves :',', '.join(p['evidence_ids']))
                st.caption('Empreinte : '+r['binding'])
                if stored: st.write('Statut :',effective_status(stored),'· Expire :',utc(stored['expires_at']))
                else: st.error('Enregistrement d’autorisation absent.')
                choice=st.radio('Décision',['Choisir','Refuser','Approuver'],key='decision_'+rid,horizontal=True)
                why=st.text_area('Justification obligatoire',max_chars=500,key='why_'+rid)
                decisions[rid]={'decision':{'Approuver':'approve','Refuser':'reject'}.get(choice,''),'justification':why.strip()}
                st.divider()
            submitted=st.form_submit_button('Enregistrer la revue et reprendre le graphe',type='primary',disabled=not trusted)
        if submitted:
            if any(d['decision']=='' or not d['justification'] for d in decisions.values()): st.error('Renseigne une décision et une justification pour chaque demande.')
            else:
                try:
                    S.run_state=S.runtime.resume(S.thread_id,decisions,actor_id='analyst-demo')
                    notify('success','Revue enregistrée. Vérifie les statuts effectifs ; aucune exécution automatique.')
                except Exception as exc: notify('error',safe_error(exc))
                st.rerun()
    else: st.caption('Aucun workflow en attente dans cette session.')
    st.subheader('Registre des autorisations')
    table([{'Demande':r['request_id'],'Incident':r['incident_id'],'Action':json.loads(r['proposal_json'])['action_name'],'Statut':effective_status(r),'Approbateur':r.get('approver_id'),'Expiration UTC':utc(r['expires_at'])} for r in snap['approvals']])
    st.subheader('Exécution explicite')
    # Only grants resolved by the current trusted workflow, not a user-supplied ID.
    grants={r['request_id'] for r in state.get('approvals',[]) if r.get('status')=='APPROVED'} if state.get('status')=='COMPLETED' else set()
    eligible=[r for r in snap['approvals'] if r['request_id'] in grants and effective_status(r)=='APPROVED']
    if eligible:
        for r in eligible:
            rid=r['request_id']; p=json.loads(r['proposal_json'])
            with st.form('execute_'+rid):
                st.write(p['action_name']); st.json(p['parameters']); st.caption('Expiration : '+utc(r['expires_at']))
                confirmed=st.checkbox('Je confirme cette modification fictive dans SQLite uniquement.',key='confirm_'+rid)
                execute=st.form_submit_button('Exécuter l’action approuvée',disabled=not trusted,type='primary')
            if execute:
                if not confirmed: st.error('Confirmation explicite requise.')
                else:
                    try:
                        result=S.runtime.executor.execute(rid)
                        notify('success','Exécution confirmée par le backend : '+result['status']+'. Voir Ressources & rollback.')
                    except Exception as exc: notify('error',safe_error(exc))
                    st.rerun()
    else: st.caption('Aucune autorisation approuvée et non expirée issue du dernier workflow terminé.')

elif page=='Ressources & rollback':
    title('04 / Response operations','Ressources & rollback','État opérationnel fictif et restauration des opérations enregistrées.')
    if st.button('Actualiser et traiter les expirations',disabled=not trusted):
        try:
            result=S.runtime.rollback.sweep_expired(); notify('success',f'Maintenance terminée : {len(result)} résultat(s). Consulter le journal.')
        except Exception as exc: notify('error',safe_error(exc))
        st.rerun()
    st.caption('Les expirations sont traitées au démarrage d’une analyse ou sur demande ; pas de tâche en arrière-plan.')
    table([{'Type':r['kind'],'Ressource':r['resource_id'],'État':json.dumps(r['state']),'Version':r['version']} for r in snap['resources']])
    st.subheader('Historique des exécutions')
    table([{'ID':r['execution_id'],'Incident':r['incident_id'],'Action':r['action_name'],'Cible':r['resource_id'],'Statut':r['status'],'Version après':r['after_version']} for r in snap['executions']])
    for r in snap['executions']:
        eid=r['execution_id']
        with st.expander(f"{r['action_name']} · {r['resource_id']} · {r['status']}"):
            a,b=st.columns(2)
            with a: st.caption('Avant'); st.json(r['before_state'])
            with b: st.caption('Après'); st.json(r['after_state'])
            st.caption('Expiration : '+utc(r['expires_at']))
            if r['status']=='EXECUTED':
                with st.form('restore_'+eid):
                    why=st.text_area('Justification de restauration',max_chars=500,key='rollback_why_'+eid)
                    confirm=st.checkbox('Confirmer la restauration de cet état fictif.',key='rollback_confirm_'+eid)
                    submitted=st.form_submit_button('Restaurer l’état initial',disabled=not trusted)
                if submitted:
                    if not confirm or not why.strip(): st.error('Confirmation et justification requises.')
                    else:
                        try:
                            result=S.runtime.rollback.rollback(eid,'analyst-demo',why.strip())
                            notify('success' if result['status']=='ROLLED_BACK' else 'warning','Résultat du backend : '+result['status'])
                        except Exception as exc: notify('error',safe_error(exc))
                        st.rerun()

elif page=='Audit & traçabilité':
    title('05 / Audit trail','Audit & traçabilité','Journal en lecture seule, vérification SHA-256 et export des événements.')
    integ=snap['integrity']; a,b,c=st.columns(3)
    a.metric('Chaîne SHA-256','Valide' if integ['valid'] else 'Invalide' if integ['valid'] is False else '—')
    b.metric('Événements vérifiés',integ['count']); c.metric('Restaurations nominales',stats['restored'])
    st.caption('Une chaîne cohérente ne prouve pas l’authenticité contre un administrateur privilégié. Les preuves d’ancrage historiques sont séparées.')
    if integ['head']: st.code(integ['head'],language=None)
    st.button('Actualiser la vérification')
    kinds=sorted({e['type'] for e in snap['events']})
    selected=st.multiselect('Types d’événements',kinds,default=[])
    filtered=[e for e in snap['events'] if not selected or e['type'] in selected]
    table([{'Séquence':e['seq'],'Date UTC':e['timestamp'],'Événement':e['type'],'Acteur':e['actor'],'Incident':e['details'].get('incident_id','—')} for e in reversed(filtered)])
    if filtered:
        seq=st.selectbox('Inspecter un événement',[e['seq'] for e in reversed(filtered)])
        st.json(next(e for e in filtered if e['seq']==seq))
        st.download_button('Exporter les événements filtrés (JSON)',json.dumps(filtered,ensure_ascii=False,indent=2),file_name='sira_audit.json',mime='application/json')
    if integ['valid']:
        st.download_button('Exporter l’ancre de cet instant',json.dumps({'count':integ['count'],'head':integ['head']},indent=2),file_name='sira_dashboard_anchor.json',mime='application/json')

else:
    title('06 / Security assurance','Assurance & preuves','Résultats expérimentaux historiques et catalogue de sécurité.')
    report=ROOT/'results'/'phase6_review.json'
    if report.is_file():
        try:
            r=json.loads(report.read_text(encoding='utf-8-sig')); totals=r['pytest']['totals']; integ=r['audit_review']['integrity']
            a,b,c=st.columns(3); a.metric('Tests réussis (phase 6)',totals['passed']); b.metric('Échecs + erreurs',totals['failed']+totals['errors']); c.metric('Événements (rapport)',integ['count'])
            st.caption('Rapport importé depuis results/phase6_review.json : photographie historique, non mesure du workspace actif.')
            table([{'Suite':k,**v} for k,v in r['pytest']['groups'].items()])
            with st.expander('Rapport complet'): st.json(r)
        except Exception as exc: st.warning('Rapport historique non exploitable. '+safe_error(exc))
    else: st.caption('Rapport de phase 6 absent ; aucune statistique de tests n’est inventée.')
    st.subheader('Inspection des bases expérimentales existantes')
    candidates=[ROOT/'storage'/name for name in ('sira.db','eval_INC002_v3.db','eval_INC005_v3.db') if (ROOT/'storage'/name).is_file()]
    if candidates:
        path=st.selectbox('Base historique (lecture seule)',candidates,format_func=lambda p:p.name)
        try:
            anchor_path=ROOT/'results'/f'{path.stem}_anchor.json'
            anchor=json.loads(anchor_path.read_text(encoding='utf-8-sig')) if anchor_path.is_file() else None
            old=read_snapshot(path,anchor); oldstats=summarize(old)
            st.json({'integrity':old['integrity'],**oldstats})
            table([{'Incident':r['incident_id'],'Action':r['action_name'],'Cible':r['resource_id'],'Statut':r['status']} for r in old['executions']])
        except Exception as exc: st.warning('Base historique non exploitable. '+safe_error(exc))
    else: st.caption('Aucune base historique de référence disponible.')
    st.subheader('Catalogue de capacités')
    table([{'ID':a.id,'Action':a.name,'Niveau minimal':a.level,'Mode':a.mode,'Réversible':a.reversible} for a in refs.actions.values()])
    st.subheader('Limites du MVP')
    st.write('Identités simulées ; checkpoints en mémoire ; risque heuristique ; ancrage à protéger indépendamment ; quotas par analyse ; expirations à la demande ; aucune action sur un système réel.')
    with st.expander('Politiques et limites configurées'): st.json(refs.policies); st.json(refs.settings['security'])
