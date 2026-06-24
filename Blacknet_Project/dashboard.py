import sqlite3
import pandas as pd
import streamlit as st
import plotly.express as px
import pycountry

st.set_page_config(page_title="BLACKNET SOC", layout="wide")

# High-contrast, clean SOC CSS
st.markdown("""
    <style>
    .stApp { background-color: #030303; }
    h1 { color: #00e5ff !important; font-weight: 800 !important; }
    h2, h3 { color: #ffffff !important; border-bottom: 1px solid #333; padding-bottom: 10px; }
    .kpi-card { background: #0a0a0a; border: 1px solid #333; padding: 20px; border-radius: 4px; text-align: center; }
    .kpi-value { font-size: 2rem; font-weight: bold; color: #ffffff; }
    .kpi-label { font-size: 0.8rem; color: #aaaaaa; text-transform: uppercase; }
    </style>
""", unsafe_allow_html=True)

@st.cache_data(ttl=5)
def load_data():
    conn = sqlite3.connect('blacknet.db')
    df = pd.read_sql_query("SELECT * FROM attacker_logs", conn)
    conn.close()
    return df

def get_iso3(iso2):
    try: return pycountry.countries.get(alpha_2=iso2).alpha_3
    except: return 'UNK'

df = load_data()
st.title("🕷️ BLACKNET // THREAT CENTER")

if df.empty:
    st.info("System operational. Waiting for telemetry...")
else:
    df['iso3'] = df['country'].apply(get_iso3)
    
    # KPIs: Explicitly defining 4 columns
    cols = st.columns(4)
    metrics = [
        ("Intrusions", len(df), "#ffffff"),
        ("Hostile IPs", df['src_ip'].nunique(), "#00e5ff"),
        ("Critical", len(df[df['threat_score'] > 50]), "#ff4b4b"),
        ("Top Vector", str(df['behavior_category'].value_counts().idxmax()), "#bf40ff")
    ]
    for i, col in enumerate(cols):
        label, val, color = metrics[i]
        col.markdown(f'<div class="kpi-card"><div class="kpi-label">{label}</div><div class="kpi-value" style="color: {color};">{val}</div></div>', unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # Globe and Tactics
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("🌐 Global Threat Map")
        map_df = df[df['country'] != 'Unknown']
        fig_globe = px.scatter_geo(map_df, locations="iso3", color="threat_score", 
                                   projection="orthographic", color_continuous_scale='Reds')
        fig_globe.update_layout(paper_bgcolor="rgba(0,0,0,0)", geo=dict(bgcolor="rgba(0,0,0,0)", showcountries=True, countrycolor="#333"))
        st.plotly_chart(fig_globe, use_container_width=True)
        
    with col2:
        st.subheader("Tactical Analysis")
        fig_pie = px.pie(df, names='behavior_category', hole=0.6, color_discrete_sequence=px.colors.qualitative.Prism)
        fig_pie.update_layout(paper_bgcolor="rgba(0,0,0,0)", font_color="#e0e0e0")
        st.plotly_chart(fig_pie, use_container_width=True)

    # Logs
    st.subheader("Live Adversary Telemetry Feed")
    st.dataframe(df[['timestamp', 'src_ip', 'country', 'command', 'behavior_category', 'threat_score']].sort_values(by='timestamp', ascending=False), use_container_width=True)
