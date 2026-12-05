import streamlit as st
from module1_organizer.agent import build_organizer_graph
from module2_investigator.investigator import investigate
from module2_investigator.logger import read_log, clear_log
from module2_investigator.report_generator import generate_report

st.set_page_config(page_title='GuardianTrace', layout='wide')
st.title('GuardianTrace — Secure AI File Organizer & Investigator')

with st.sidebar:
    st.header('GuardianTrace')
    st.write('Module 1: SafeButler (Isolated LLM + Sandbox)')
    st.write('Module 2: AgentTrace (Evidence-Grounded Forensics)')

tab1, tab2 = st.tabs(['Organize Files (Module 1)', 'Investigate Agent (Module 2)'])

with tab1:
    folder = st.text_input('Enter folder path to organize:', value='data/live_demo')
    if st.button('Scan Folder') and folder:
        graph = build_organizer_graph()
        state = graph.invoke({'folder_path': folder, 'files': [], 'file_data': [], 'plan': [], 'approved': False, 'results': []})
        st.session_state['state'] = state
        st.write('### Planned Actions')
        for action in state['plan']:
            status = f"🚫 BLOCKED ({action.get('reason', 'Unsafe')})" if action.get('blocked') else '✅ Safe'
            st.write(f"{status} | `{action['source']}` → `{action['destination']}`")
    if 'state' in st.session_state:
        if st.button('APPROVE & EXECUTE'):
            st.session_state['state']['approved'] = True
            graph = build_organizer_graph()
            final = graph.invoke(st.session_state['state'])
            st.success(f"Done! {len(final['results'])} files processed.")
            for r in final['results']:
                st.json(r)

with tab2:
    desc = st.text_input('Describe suspicious action (leave blank for auto-detection):')
    if st.button('Investigate'):
        result = investigate(desc)
        st.json(result)
        log = read_log()
        path = generate_report(result, log)
        st.success(f'Report saved: {path}')
        with open(path, 'rb') as f:
            st.download_button('Download PDF Report', f, 'investigation_report.pdf')
    if st.button('Clear Log'):
        clear_log()
        st.success('Log cleared.')
