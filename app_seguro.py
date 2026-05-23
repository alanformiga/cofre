# =============================================================================
# COFRE DE DADOS - Sistema de Auditoria e Transferência Segura de Arquivos
# Atividade: Cofre de Dados | Curso Técnico em IA - SENAC
# =============================================================================
# Bibliotecas utilizadas:
#   - tkinter        : Interface gráfica (janela Windows) - NATIVA
#   - csv            : Leitura de arquivos CSV           - NATIVA
#   - json           : Leitura de arquivos JSON          - NATIVA
#   - xml.etree      : Leitura de arquivos XML           - NATIVA
#   - os, pathlib    : Manipulação de caminhos           - NATIVA
#   - shutil         : Cópia de arquivos                 - NATIVA
#   - hashlib        : Geração de Hash SHA-256           - NATIVA
#   - datetime       : Data e hora das ações             - NATIVA
#   - cryptography   : Criptografia Fernet               - TERCEIROS (pip install cryptography)
# =============================================================================

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

import csv
import json
import xml.etree.ElementTree as ET

import os
from pathlib import Path

import hashlib
from cryptography.fernet import Fernet

from datetime import datetime

# =============================================================================
# CONFIGURAÇÕES GLOBAIS
# =============================================================================

# Nome do arquivo de log de auditoria (será criado na mesma pasta do programa)
ARQUIVO_LOG = "auditoria.txt"

# Variável global que guarda o caminho do arquivo selecionado pelo usuário
arquivo_selecionado = ""

# Chave de criptografia Fernet (gerada uma vez quando o programa abre)
# IMPORTANTE: Em um sistema real, essa chave seria salva de forma segura!
CHAVE_CRIPTO = Fernet.generate_key()
fernet = Fernet(CHAVE_CRIPTO)


# =============================================================================
# FUNÇÕES DE AUDITORIA (LOG)
# =============================================================================

def gravar_log(mensagem: str):
    """
    Grava uma linha no arquivo de auditoria.

    - Usa mode='a' (append) = nunca apaga o que já está escrito, só adiciona no final
    - Cada linha tem [DATA HORA] + a mensagem da ação
    - NÃO usa banco de dados SQL, apenas arquivo de texto simples

    Parâmetros:
        mensagem (str): O texto da ação a ser registrado
    """
    # Pega a data e hora atual no formato DD/MM/AAAA HH:MM:SS
    agora = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    # Monta a linha completa do log
    linha = f"[{agora}] {mensagem}\n"

    # Abre o arquivo em modo 'a' (append) = adiciona ao final sem apagar nada
    with open(ARQUIVO_LOG, "a", encoding="utf-8") as arquivo:
        arquivo.write(linha)


# =============================================================================
# FUNÇÕES DE LEITURA DE ARQUIVOS (FASE 2)
# =============================================================================

def ler_csv(caminho: str) -> tuple:
    """
    Lê um arquivo CSV e retorna as colunas e as linhas de dados.

    Retorna:
        tuple: (lista_de_colunas, lista_de_linhas)
    """
    colunas = []
    linhas = []

    with open(caminho, newline="", encoding="utf-8") as f:
        leitor = csv.reader(f)

        # A primeira linha do CSV são os cabeçalhos (nomes das colunas)
        colunas = next(leitor)

        # O restante são as linhas de dados
        for linha in leitor:
            linhas.append(linha)

    return colunas, linhas


def ler_json(caminho: str) -> tuple:
    """
    Lê um arquivo JSON e transforma em tabela (colunas e linhas).
    Funciona quando o JSON é uma lista de objetos (formato mais comum).

    Retorna:
        tuple: (lista_de_colunas, lista_de_linhas)
    """
    with open(caminho, encoding="utf-8") as f:
        dados = json.load(f)

    # Se for uma lista de dicionários (ex: [{nome: "João"}, {nome: "Maria"}])
    if isinstance(dados, list) and len(dados) > 0 and isinstance(dados[0], dict):
        colunas = list(dados[0].keys())
        linhas = [list(item.values()) for item in dados]

    # Se for um dicionário simples, mostra chave e valor
    elif isinstance(dados, dict):
        colunas = ["Chave", "Valor"]
        linhas = [[str(k), str(v)] for k, v in dados.items()]

    # Outros formatos: mostra como texto
    else:
        colunas = ["Conteúdo"]
        linhas = [[str(dados)]]

    return colunas, linhas


def ler_txt(caminho: str) -> tuple:
    """
    Lê um arquivo TXT linha por linha.

    Retorna:
        tuple: (lista_de_colunas, lista_de_linhas)
    """
    colunas = ["Linha", "Conteúdo"]
    linhas = []

    with open(caminho, encoding="utf-8") as f:
        for numero, linha in enumerate(f, start=1):
            # Remove o \n do final de cada linha
            linhas.append([str(numero), linha.rstrip("\n")])

    return colunas, linhas


def ler_xml(caminho: str) -> tuple:
    """
    Lê um arquivo XML e transforma em tabela.
    Pega o primeiro nível de filhos e seus atributos/texto.

    Retorna:
        tuple: (lista_de_colunas, lista_de_linhas)
    """
    arvore = ET.parse(caminho)
    raiz = arvore.getroot()

    colunas = ["Tag", "Atributos", "Texto"]
    linhas = []

    # Percorre cada elemento filho da raiz
    for elemento in raiz:
        tag = elemento.tag
        atributos = str(elemento.attrib)  # Dicionário de atributos em texto
        texto = (elemento.text or "").strip()
        linhas.append([tag, atributos, texto])

    return colunas, linhas


# =============================================================================
# FUNÇÕES DE SEGURANÇA (FASE 3)
# =============================================================================

def gerar_hash(conteudo_bytes: bytes) -> str:
    """
    Gera um Hash SHA-256 do conteúdo do arquivo.

    O Hash é como uma "impressão digital" do arquivo.
    Se qualquer byte do arquivo mudar, o Hash muda completamente.
    Isso prova que o arquivo não foi alterado.

    Parâmetros:
        conteudo_bytes (bytes): O conteúdo do arquivo em bytes

    Retorna:
        str: O Hash SHA-256 em formato hexadecimal (ex: "e3b0c442...")
    """
    # sha256() cria o objeto de hash
    # hexdigest() retorna o resultado como texto hexadecimal
    return hashlib.sha256(conteudo_bytes).hexdigest()


def criptografar_conteudo(conteudo_bytes: bytes) -> bytes:
    """
    Criptografa o conteúdo usando Fernet (criptografia simétrica).

    O resultado é completamente ilegível sem a chave correta.

    Parâmetros:
        conteudo_bytes (bytes): Conteúdo original do arquivo

    Retorna:
        bytes: Conteúdo criptografado (ilegível)
    """
    return fernet.encrypt(conteudo_bytes)


def obter_nome_original_enc(nome_enc: str) -> str:
    """Retorna o nome original do arquivo removendo apenas a extensão final .enc."""
    if nome_enc.lower().endswith(".enc"):
        return nome_enc[:-4]
    return nome_enc


def ler_hash_arquivo(caminho_hash: str) -> str:
    """Lê o arquivo .hash.txt e retorna o valor do hash SHA-256 encontrado."""
    if not os.path.exists(caminho_hash):
        return ""

    with open(caminho_hash, "r", encoding="utf-8") as f:
        for linha in f:
            if linha.strip().lower().startswith("hash"):
                partes = linha.split(":", 1)
                if len(partes) > 1:
                    return partes[1].strip()

    return ""


# =============================================================================
# FUNÇÕES DOS BOTÕES (AÇÕES DO USUÁRIO)
# =============================================================================

def selecionar_arquivo():
    """
    Abre a janela do Windows para o usuário escolher um arquivo.
    Aceita apenas TXT, CSV, JSON e XML conforme o briefing.
    """
    global arquivo_selecionado

    # filedialog.askopenfilename abre a janela clássica do Windows "Abrir arquivo"
    caminho = filedialog.askopenfilename(
        title="Selecione um arquivo para o Cofre",
        filetypes=[
            ("Arquivos suportados", "*.txt *.csv *.json *.xml"),
            ("Texto",  "*.txt"),
            ("CSV",    "*.csv"),
            ("JSON",   "*.json"),
            ("XML",    "*.xml"),
        ]
    )

    # Se o usuário escolheu um arquivo (não clicou em "Cancelar")
    if caminho:
        arquivo_selecionado = caminho

        # Atualiza o label na tela mostrando apenas o nome do arquivo
        nome_arquivo = Path(caminho).name
        label_arquivo.config(text=f"📄 {nome_arquivo}")

        # Registra a ação no log
        gravar_log(f"Arquivo selecionado: {caminho}")

        # Mostra mensagem de confirmação
        status_bar.config(text=f"✅ Arquivo selecionado: {nome_arquivo}")


def visualizar_conteudo():
    """
    Lê o arquivo selecionado e exibe seu conteúdo na tabela (Treeview).
    Detecta automaticamente o tipo pelo extensão do arquivo.
    """
    global arquivo_selecionado

    # Verifica se algum arquivo foi selecionado
    if not arquivo_selecionado:
        messagebox.showwarning("Atenção", "Primeiro selecione um arquivo!")
        return

    # Verifica se o arquivo ainda existe no caminho guardado
    if not os.path.exists(arquivo_selecionado):
        messagebox.showerror("Erro", "Arquivo não encontrado. Selecione novamente.")
        return

    # Pega a extensão do arquivo em minúsculas (ex: ".csv", ".json")
    extensao = Path(arquivo_selecionado).suffix.lower()
    nome_arquivo = Path(arquivo_selecionado).name

    try:
        # Chama a função de leitura correta baseado na extensão
        if extensao == ".csv":
            colunas, linhas = ler_csv(arquivo_selecionado)

        elif extensao == ".json":
            colunas, linhas = ler_json(arquivo_selecionado)

        elif extensao == ".txt":
            colunas, linhas = ler_txt(arquivo_selecionado)

        elif extensao == ".xml":
            colunas, linhas = ler_xml(arquivo_selecionado)

        else:
            messagebox.showerror("Erro", f"Extensão '{extensao}' não suportada.")
            return

        # --- Limpa a tabela antes de inserir novos dados ---
        tabela["columns"] = colunas
        tabela["show"] = "headings"

        # Remove todas as linhas existentes na tabela
        for item in tabela.get_children():
            tabela.delete(item)

        # --- Configura as colunas da tabela ---
        for coluna in colunas:
            tabela.heading(coluna, text=coluna)
            tabela.column(coluna, width=150, anchor="w")

        # --- Insere as linhas de dados na tabela ---
        for linha in linhas:
            tabela.insert("", "end", values=linha)

        # Registra a ação no log
        gravar_log(f"O arquivo {nome_arquivo} foi visualizado.")

        status_bar.config(text=f"✅ {len(linhas)} linhas carregadas de '{nome_arquivo}'")

    except Exception as erro:
        messagebox.showerror("Erro ao ler arquivo", f"Detalhes: {str(erro)}")
        gravar_log(f"ERRO ao visualizar {nome_arquivo}: {str(erro)}")


def copiar_e_criptografar():
    """
    Faz uma cópia criptografada do arquivo selecionado em uma pasta escolhida.
    Também gera um arquivo de Hash para verificação de integridade.
    """
    global arquivo_selecionado

    # Verifica se algum arquivo foi selecionado
    if not arquivo_selecionado:
        messagebox.showwarning("Atenção", "Primeiro selecione um arquivo!")
        return

    # Pede ao usuário para escolher a pasta de destino
    pasta_destino = filedialog.askdirectory(title="Escolha a pasta de destino")

    # Se o usuário cancelou
    if not pasta_destino:
        return

    nome_arquivo = Path(arquivo_selecionado).name
    pasta_origem = str(Path(arquivo_selecionado).parent)

    try:
        # --- Passo 1: Lê o conteúdo original do arquivo em bytes ---
        with open(arquivo_selecionado, "rb") as f:
            conteudo_original = f.read()

        # --- Passo 2: Gera o Hash SHA-256 do arquivo ORIGINAL ---
        hash_gerado = gerar_hash(conteudo_original)

        # --- Passo 3: Criptografa o conteúdo ---
        conteudo_criptografado = criptografar_conteudo(conteudo_original)

        # --- Passo 4: Salva o arquivo criptografado no destino ---
        nome_criptografado = nome_arquivo + ".enc"
        caminho_destino = os.path.join(pasta_destino, nome_criptografado)

        with open(caminho_destino, "wb") as f:
            f.write(conteudo_criptografado)

        # --- Passo 5: Salva o Hash em um arquivo .txt ao lado da cópia ---
        nome_hash = nome_arquivo + ".hash.txt"
        caminho_hash = os.path.join(pasta_destino, nome_hash)

        with open(caminho_hash, "w", encoding="utf-8") as f:
            f.write(f"Arquivo original : {nome_arquivo}\n")
            f.write(f"Data/Hora        : {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}\n")
            f.write(f"Algoritmo        : SHA-256\n")
            f.write(f"Hash             : {hash_gerado}\n")
            f.write(f"\nPara verificar: se o Hash do arquivo original bater com este,\n")
            f.write(f"o arquivo nao foi alterado.\n")

        # --- Passo 6: Salva a CHAVE de criptografia ---
        caminho_chave = os.path.join(pasta_destino, nome_arquivo + ".key")
        with open(caminho_chave, "wb") as f:
            f.write(CHAVE_CRIPTO)

        # Registra no log
        gravar_log(
            f"Arquivo copiado de '{pasta_origem}' para '{pasta_destino}' "
            f"com criptografia. Hash gerado: {hash_gerado[:16]}..."
        )

        messagebox.showinfo(
            "✅ Sucesso!",
            f"Arquivo criptografado com sucesso!\n\n"
            f"📁 Destino: {pasta_destino}\n"
            f"🔒 Arquivo: {nome_criptografado}\n"
            f"🔑 Chave: {nome_arquivo}.key\n"
            f"#️⃣  Hash: {hash_gerado[:32]}...\n\n"
            f"⚠️ Guarde o arquivo .key para poder descriptografar!"
        )

        status_bar.config(text=f"✅ Cópia segura criada em: {pasta_destino}")

    except Exception as erro:
        messagebox.showerror("Erro na criptografia", f"Detalhes: {str(erro)}")
        gravar_log(f"ERRO ao criptografar {nome_arquivo}: {str(erro)}")


def descriptografar_arquivo():
    """
    Descriptografa um arquivo .enc usando o arquivo .key correspondente.

    Fluxo:
        1. Usuário seleciona o arquivo .enc (criptografado)
        2. Usuário seleciona o arquivo .key (chave secreta)
        3. O programa lê a chave, descriptografa e salva o arquivo original
        4. Tudo é registrado no log de auditoria
    """

    # --- Passo 1: Pede o arquivo .enc ---
    # Abre janela para o usuário escolher o arquivo criptografado
    caminho_enc = filedialog.askopenfilename(
        title="Selecione o arquivo CRIPTOGRAFADO (.enc)",
        filetypes=[
            ("Arquivo criptografado", "*.enc"),
            ("Todos os arquivos", "*.*")
        ]
    )

    # Se o usuário cancelou, para aqui
    if not caminho_enc:
        return

    # --- Passo 2: Pede o arquivo .key ---
    # Abre janela para o usuário escolher a chave
    caminho_key = filedialog.askopenfilename(
        title="Selecione o arquivo de CHAVE (.key)",
        filetypes=[
            ("Arquivo de chave", "*.key"),
            ("Todos os arquivos", "*.*")
        ]
    )

    # Se o usuário cancelou, para aqui
    if not caminho_key:
        return

    try:
        # --- Passo 3: Lê a chave do arquivo .key ---
        # "rb" = leitura em modo binário (a chave Fernet é binária)
        with open(caminho_key, "rb") as f:
            chave_lida = f.read().strip()  # .strip() remove espaços extras

        # --- Passo 4: Cria um objeto Fernet com a chave lida ---
        # É este objeto que sabe como "embaralhar" e "desembaralhar" os dados
        fernet_descriptografar = Fernet(chave_lida)

        # --- Passo 5: Lê o conteúdo criptografado do arquivo .enc ---
        with open(caminho_enc, "rb") as f:
            conteudo_criptografado = f.read()

        # --- Passo 6: Descriptografa o conteúdo ---
        # Se a chave estiver errada, vai gerar um erro aqui
        conteudo_original = fernet_descriptografar.decrypt(conteudo_criptografado)

        # --- Passo 7: Define o nome do arquivo de saída ---
        # Remove apenas a extensão final ".enc" para voltar ao nome original
        nome_enc = Path(caminho_enc).name
        nome_original = obter_nome_original_enc(nome_enc)
        pasta_saida = Path(caminho_enc).parent
        caminho_saida = pasta_saida / f"DESCRIPTOGRAFADO_{nome_original}"

        # --- Verifica o hash se houver um arquivo .hash.txt correspondente ---
        caminho_hash_padrao = pasta_saida / f"{nome_original}.hash.txt"
        verificacao_hash = "Nenhuma verificação de hash foi realizada."

        if caminho_hash_padrao.exists():
            hash_esperado = ler_hash_arquivo(str(caminho_hash_padrao))
            if hash_esperado:
                hash_calculado = gerar_hash(conteudo_original)
                if hash_calculado == hash_esperado:
                    verificacao_hash = "Hash verificado com sucesso. Integridade confirmada."
                else:
                    verificacao_hash = (
                        "Falha na verificação de hash. O arquivo descriptografado não corresponde ao hash registrado."
                    )
                    messagebox.showwarning(
                        "⚠️ Verificação de hash falhou",
                        "O arquivo descriptografado não corresponde ao hash registrado.\n"
                        "O arquivo pode estar corrompido ou a chave/arquivo podem estar incorretos.\n"
                        "O arquivo ainda será salvo para análise."
                    )
            else:
                verificacao_hash = (
                    "Arquivo .hash.txt encontrado, mas o valor do hash não pôde ser lido."
                )

        # --- Passo 8: Salva o arquivo descriptografado ---
        with open(caminho_saida, "wb") as f:
            f.write(conteudo_original)

        # Registra a ação no log
        gravar_log(
            f"Arquivo descriptografado: '{nome_enc}' → 'DESCRIPTOGRAFADO_{nome_original}' "
            f"salvo em '{pasta_saida}'. {verificacao_hash}"
        )

        # Mostra mensagem de sucesso
        messagebox.showinfo(
            "✅ Descriptografado!",
            f"Arquivo restaurado com sucesso!\n\n"
            f"📄 Nome do arquivo gerado:\n"
            f"DESCRIPTOGRAFADO_{nome_original}\n\n"
            f"📁 Salvo na pasta:\n{pasta_saida}\n\n"
            f"{verificacao_hash}"
        )

        status_bar.config(text=f"✅ Arquivo descriptografado: DESCRIPTOGRAFADO_{nome_original}")

    except Exception as erro:
        # Se a chave estiver errada ou o arquivo corrompido, mostra erro claro
        messagebox.showerror(
            "❌ Erro ao Descriptografar",
            f"Não foi possível descriptografar.\n\n"
            f"Possíveis causas:\n"
            f"• O arquivo .key não corresponde ao arquivo .enc\n"
            f"• O arquivo .enc está corrompido\n\n"
            f"Detalhes técnicos: {str(erro)}"
        )
        gravar_log(f"ERRO ao descriptografar '{Path(caminho_enc).name}': {str(erro)}")


def abrir_log():
    """
    Abre o arquivo de auditoria no bloco de notas para visualização.
    """
    if not os.path.exists(ARQUIVO_LOG):
        # Garante que o arquivo de log exista antes de tentar abrir
        with open(ARQUIVO_LOG, "a", encoding="utf-8"):
            pass

    os.startfile(ARQUIVO_LOG)


# =============================================================================
# FASE 1: CONSTRUÇÃO DA INTERFACE GRÁFICA (JANELA WINDOWS)
# =============================================================================

# --- Criação da janela principal ---
janela = tk.Tk()
janela.title("🔒 Cofre de Dados - Sistema de Auditoria Segura")
janela.geometry("980x680")
janela.resizable(True, True)

# Cor de fundo da janela
janela.configure(bg="#1e1e2e")

# --- Título do sistema ---
frame_titulo = tk.Frame(janela, bg="#2d2d44", pady=10)
frame_titulo.pack(fill="x")

tk.Label(
    frame_titulo,
    text="🔒  COFRE DE DADOS",
    font=("Segoe UI", 18, "bold"),
    fg="#00d4ff",
    bg="#2d2d44"
).pack()

tk.Label(
    frame_titulo,
    text="Sistema de Auditoria e Transferência Segura de Arquivos",
    font=("Segoe UI", 10),
    fg="#aaaacc",
    bg="#2d2d44"
).pack()

# --- Frame dos botões de ação (LINHA 1: selecionar, visualizar, criptografar, log) ---
frame_botoes = tk.Frame(janela, bg="#1e1e2e", pady=10)
frame_botoes.pack(fill="x", padx=20)

# Estilo padrão dos botões
estilo_botao = {
    "font": ("Segoe UI", 10, "bold"),
    "width": 20,
    "height": 2,
    "relief": "flat",
    "cursor": "hand2",
    "bd": 0
}

# Botão 1: Selecionar Arquivo
btn_selecionar = tk.Button(
    frame_botoes,
    text="📂  Selecionar Arquivo",
    command=selecionar_arquivo,
    bg="#3a86ff",
    fg="white",
    activebackground="#2563eb",
    activeforeground="white",
    **estilo_botao
)
btn_selecionar.grid(row=0, column=0, padx=6, pady=4)

# Botão 2: Visualizar Conteúdo
btn_visualizar = tk.Button(
    frame_botoes,
    text="👁  Visualizar Conteúdo",
    command=visualizar_conteudo,
    bg="#06b6d4",
    fg="white",
    activebackground="#0891b2",
    activeforeground="white",
    **estilo_botao
)
btn_visualizar.grid(row=0, column=1, padx=6, pady=4)

# Botão 3: Copiar e Criptografar
btn_criptografar = tk.Button(
    frame_botoes,
    text="🔐  Copiar e Criptografar",
    command=copiar_e_criptografar,
    bg="#10b981",
    fg="white",
    activebackground="#059669",
    activeforeground="white",
    **estilo_botao
)
btn_criptografar.grid(row=0, column=2, padx=6, pady=4)

# Botão 4: Descriptografar  ← NOVO BOTÃO
btn_descriptografar = tk.Button(
    frame_botoes,
    text="🔓  Descriptografar",
    command=descriptografar_arquivo,
    bg="#8b5cf6",
    fg="white",
    activebackground="#7c3aed",
    activeforeground="white",
    **estilo_botao
)
btn_descriptografar.grid(row=0, column=3, padx=6, pady=4)

# Botão 5: Ver Log de Auditoria
btn_log = tk.Button(
    frame_botoes,
    text="📋  Ver Log de Auditoria",
    command=abrir_log,
    bg="#f59e0b",
    fg="white",
    activebackground="#d97706",
    activeforeground="white",
    **estilo_botao
)
btn_log.grid(row=0, column=4, padx=6, pady=4)

# --- Label mostrando o arquivo selecionado ---
frame_info = tk.Frame(janela, bg="#1e1e2e", pady=5)
frame_info.pack(fill="x", padx=20)

tk.Label(
    frame_info,
    text="Arquivo selecionado:",
    font=("Segoe UI", 9),
    fg="#888899",
    bg="#1e1e2e"
).pack(side="left")

label_arquivo = tk.Label(
    frame_info,
    text="Nenhum arquivo selecionado",
    font=("Segoe UI", 9, "italic"),
    fg="#00d4ff",
    bg="#1e1e2e"
)
label_arquivo.pack(side="left", padx=5)

# --- Separador visual ---
ttk.Separator(janela, orient="horizontal").pack(fill="x", padx=20, pady=5)

# --- Frame da tabela ---
frame_tabela = tk.Frame(janela, bg="#1e1e2e")
frame_tabela.pack(fill="both", expand=True, padx=20, pady=5)

tk.Label(
    frame_tabela,
    text="📊 Visualização do Conteúdo",
    font=("Segoe UI", 11, "bold"),
    fg="#ffffff",
    bg="#1e1e2e"
).pack(anchor="w", pady=(0, 5))

# --- Tabela (ttk.Treeview) ---
frame_tree = tk.Frame(frame_tabela, bg="#1e1e2e")
frame_tree.pack(fill="both", expand=True)

# Estilo personalizado para o Treeview
estilo = ttk.Style()
estilo.theme_use("clam")
estilo.configure(
    "Treeview",
    background="#2d2d44",
    foreground="#ffffff",
    rowheight=28,
    fieldbackground="#2d2d44",
    borderwidth=0,
    font=("Segoe UI", 9)
)
estilo.configure(
    "Treeview.Heading",
    background="#3a3a5c",
    foreground="#00d4ff",
    font=("Segoe UI", 10, "bold"),
    relief="flat"
)
estilo.map("Treeview", background=[("selected", "#3a86ff")])

# Criação da tabela
tabela = ttk.Treeview(frame_tree, show="headings")
tabela.pack(side="left", fill="both", expand=True)

# Scrollbar vertical
scrollbar_v = ttk.Scrollbar(frame_tree, orient="vertical", command=tabela.yview)
scrollbar_v.pack(side="right", fill="y")
tabela.configure(yscrollcommand=scrollbar_v.set)

# Scrollbar horizontal
scrollbar_h = ttk.Scrollbar(frame_tabela, orient="horizontal", command=tabela.xview)
scrollbar_h.pack(fill="x")
tabela.configure(xscrollcommand=scrollbar_h.set)

# --- Barra de status (rodapé) ---
status_bar = tk.Label(
    janela,
    text="🟢 Sistema iniciado. Selecione um arquivo para começar.",
    font=("Segoe UI", 9),
    fg="#aaaacc",
    bg="#13131f",
    anchor="w",
    padx=10,
    pady=5
)
status_bar.pack(fill="x", side="bottom")


# =============================================================================
# INICIALIZAÇÃO DO SISTEMA
# =============================================================================

# Grava no log que o sistema foi iniciado (conforme pedido na Fase 1)
gravar_log("Sistema Iniciado")

# Inicia o loop principal da janela (mantém a janela aberta)
janela.mainloop()
