import streamlit as st
import subprocess
import json
import pandas as pd
import os
import urllib.request
import zipfile
from io import BytesIO

st.set_page_config(page_title="Nuclei 漏洞掃描器", layout="wide")

# 定義檔案名稱與路徑
NUCLEI_URL = "https://github.com/projectdiscovery/nuclei/releases/download/v3.2.0/nuclei_3.2.0_linux_amd64.zip"
NUCLEI_DIR = os.getcwd() # 取得當前工作目錄
NUCLEI_EXEC = os.path.join(NUCLEI_DIR, "nuclei")

# ==========================================
# 自動安裝與初始化 Nuclei (強化版)
# ==========================================
@st.cache_resource(show_spinner=False)
def setup_nuclei():
    if not os.path.exists(NUCLEI_EXEC):
        with st.spinner("初次執行：正在背景下載 Nuclei 引擎與更新特徵庫... (這可能需要 1-2 分鐘)"):
            try:
                # 1. 使用 Python 下載 Zip 檔
                response = urllib.request.urlopen(NUCLEI_URL)
                zip_data = response.read()
                
                # 2. 解壓縮
                with zipfile.ZipFile(BytesIO(zip_data)) as z:
                    z.extractall(NUCLEI_DIR)
                
                # 3. 賦予執行權限 (Linux/Mac 需要)
                os.chmod(NUCLEI_EXEC, 0o755)
                
                # 4. 更新漏洞特徵庫
                subprocess.run([NUCLEI_EXEC, "-ut"], capture_output=True)
                return True, "安裝成功"
                
            except Exception as e:
                return False, f"安裝失敗: {str(e)}"
    return True, "已安裝"

# 執行初始化檢查
is_ready, msg = setup_nuclei()
if not is_ready:
    st.error(f"Nuclei 引擎準備失敗，無法執行掃描。錯誤訊息：{msg}")
    st.stop() # 停止執行後續程式碼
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
            
        # 使用絕對路徑 NUCLEI_EXEC 來執行
        cmd = [NUCLEI_EXEC, "-u", target_url, "-j", "-o", "nuclei_output.json"]
        
        if scan_mode == "僅測試 CVE 漏洞":
            cmd.extend(["-tags", "cve"])
        elif scan_mode == "僅測試錯誤配置 (Misconfiguration)":
            cmd.extend(["-tags", "misconfig"])

        with st.spinner("Nuclei 正在掃描中，請稍候... (可能需要數分鐘)"):
            try:
                process = subprocess.run(cmd, capture_output=True, text=True)
                st.success("掃描完成！")
            except Exception as e:
                st.error(f"執行掃描時發生錯誤：{str(e)}")
                st.stop()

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
