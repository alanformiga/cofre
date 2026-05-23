# =============================================================
# DESCRIPTOGRAFAR - Cofre de Dados
# Este script abre o arquivo .enc e devolve o arquivo original
# =============================================================

from cryptography.fernet import Fernet
import tkinter as tk
from tkinter import filedialog, messagebox
from pathlib import Path

# Esconde a janela principal do tkinter (não precisamos dela)
root = tk.Tk()
root.withdraw()

print("=" * 50)
print("  🔓 DESCRIPTOGRAFAR - Cofre de Dados")
print("=" * 50)
print()

# --- PASSO 1: Seleciona o arquivo .enc (criptografado) ---
print("📂 Abrindo janela para selecionar o arquivo .enc ...")
caminho_enc = filedialog.askopenfilename(
    title="Selecione o arquivo CRIPTOGRAFADO (.enc)",
    filetypes=[("Arquivo criptografado", "*.enc")]
)

if not caminho_enc:
    print("❌ Nenhum arquivo selecionado. Encerrando.")
    exit()

print(f"✅ Arquivo selecionado: {caminho_enc}")
print()

# --- PASSO 2: Seleciona o arquivo .key (chave) ---
print("🔑 Abrindo janela para selecionar o arquivo .key ...")
caminho_key = filedialog.askopenfilename(
    title="Selecione o arquivo de CHAVE (.key)",
    filetypes=[("Arquivo de chave", "*.key")]
)

if not caminho_key:
    print("❌ Nenhuma chave selecionada. Encerrando.")
    exit()

print(f"✅ Chave selecionada: {caminho_key}")
print()

# --- PASSO 3: Lê a chave do arquivo .key ---
with open(caminho_key, "rb") as f:
    chave = f.read().strip()  # .strip() remove espaços/quebras de linha extras

# --- PASSO 4: Cria o objeto Fernet com a chave ---
fernet = Fernet(chave)

# --- PASSO 5: Lê o conteúdo criptografado ---
with open(caminho_enc, "rb") as f:
    conteudo_criptografado = f.read()

# --- PASSO 6: Descriptografa ---
try:
    conteudo_original = fernet.decrypt(conteudo_criptografado)
    print("✅ Descriptografia realizada com sucesso!")
except Exception as e:
    print(f"❌ Erro ao descriptografar: {e}")
    print("   Verifique se o arquivo .key corresponde ao arquivo .enc correto.")
    exit()

# --- PASSO 7: Define o nome do arquivo de saída ---
# Remove o ".enc" do final para voltar ao nome original
nome_original = Path(caminho_enc).name.replace(".enc", "")
pasta_destino = Path(caminho_enc).parent
caminho_saida = pasta_destino / ("DESCRIPTOGRAFADO_" + nome_original)

# --- PASSO 8: Salva o arquivo descriptografado ---
with open(caminho_saida, "wb") as f:
    f.write(conteudo_original)

print()
print("=" * 50)
print(f"✅ Arquivo restaurado com sucesso!")
print(f"📄 Nome: DESCRIPTOGRAFADO_{nome_original}")
print(f"📁 Salvo em: {pasta_destino}")
print("=" * 50)

messagebox.showinfo(
    "✅ Sucesso!",
    f"Arquivo descriptografado com sucesso!\n\n"
    f"📄 Arquivo gerado:\nDESCRIPTOGRAFADO_{nome_original}\n\n"
    f"📁 Salvo na pasta:\n{pasta_destino}"
)
