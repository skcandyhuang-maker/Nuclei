import streamlit as st
import subprocess
import json
import pandas as pd
import os
from io import BytesIO

st.set_page_config(page_title="Nuclei 漏洞掃描器", layout="wide")

# ==========================================
# 自動安裝與初始化 Nuclei (Streamlit Cloud 專用)
# ==========================================
@st.cache_resource(show_spinner=False)
def setup_nuclei():
    if not os.path.exists("./nuclei"):
        with st.spinner("初次執行：正在背景下載 Nuclei 引擎與更新特徵庫..."):
            # 下載 Linux AMD64 版本 (請依 Nuclei 最新版號微調)
            os.system("wget https://github.com/projectdiscovery/nuclei/releases/download/v3.2.0/nuclei_3.2.0_linux_amd64.zip -O nuclei.zip")
            os.system("unzip -o nuclei.zip")
            os.system("chmod +x nuclei")
            # 更新 templates
            os.system("./nuclei -ut")
        return True
    return True

setup_nuclei()
# ==========================================

st.title("🛡️ 基礎設施安全掃描平台")
st.markdown("基於 Nuclei 引擎，支援雲端執行與自訂域名部署")

target_url = st.text_input("輸入測試目標 (例如: https://example.com)", "")
scan_mode = st.selectbox("掃描模式", ["快速掃描 (預設)", "僅測試 CVE 漏洞", "僅測試錯誤配置 (Misconfiguration)"])

if st.button("🚀 開始掃描"):
    if not target_url:
        st.warning("請輸入目標 URL")
    else:
        if os.path.exists("nuclei_output.json"):
            os.remove("nuclei_output.json")
            
        # 注意這裡改用 ./nuclei 來執行當前目錄下的 binary
        cmd = ["./nuclei", "-u", target_url, "-j", "-o", "nuclei_output.json"]
        if scan_mode == "僅測試 CVE 漏洞":
            cmd.extend(["-tags", "cve"])
        elif scan_mode == "僅測試錯誤配置 (Misconfiguration)":
            cmd.extend(["-tags", "misconfig"])

        with st.spinner("Nuclei 正在掃描中，請稍候... (可能需要數分鐘)"):
            process = subprocess.run(cmd, capture_output=True, text=True)
            
        st.success("掃描完成！")

        results = []
        if os.path.exists("nuclei_output.json"):
            with open("nuclei_output.json", "r", encoding="utf-8") as f:
                for line in f:
                    try:
                        results.append(json.loads(line.strip()))
                    except:
                        pass

        if not results:
            st.info("太棒了！沒有發現任何明顯的安全風險。")
        else:
            df_data = []
            for r in results:
                df_data.append({
                    "嚴重程度": r.get("info", {}).get("severity", "unknown").upper(),
                    "漏洞名稱": r.get("info", {}).get("name", "N/A"),
                    "觸發路徑": r.get("matched-at", ""),
                    "分類標籤": ", ".join(r.get("info", {}).get("tags", [])),
                    "修復建議": r.get("info", {}).get("remediation", "無")
                })
            
            df = pd.DataFrame(df_data)

            st.subheader("📊 掃描結果統計")
            col1, col2 = st.columns([1, 2])
            
            with col1:
                severity_counts = df["嚴重程度"].value_counts()
                st.bar_chart(severity_counts)
                
            with col2:
                def color_severity(val):
                    color = 'red' if val in ['CRITICAL', 'HIGH'] else 'orange' if val == 'MEDIUM' else 'green'
                    return f'color: {color}; font-weight: bold'
                st.dataframe(df.style.map(color_severity, subset=['嚴重程度']), use_container_width=True)

            st.subheader("📥 匯出報告")
            output = BytesIO()
            with pd.ExcelWriter(output, engine='xlsxwriter') as writer:
                df.to_excel(writer, index=False, sheet_name='掃描報告')
                worksheet = writer.sheets['掃描報告']
                worksheet.set_column('A:A', 15)
                worksheet.set_column('B:B', 30)
                worksheet.set_column('C:C', 40)
                worksheet.set_column('D:D', 20)
                worksheet.set_column('E:E', 50)
            
            st.download_button(
                label="下載 Excel 格式報告",
                data=output.getvalue(),
                file_name="nuclei_scan_report.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            )
