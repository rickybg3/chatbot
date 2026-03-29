import streamlit as st
from openai import OpenAI

from security import SecurityDefense, ChatEncryptor

# ---------------------------------------------------------------------------
# Security — initialize once per server process (not per session rerun)
# ---------------------------------------------------------------------------

@st.cache_resource
def get_defense() -> SecurityDefense:
    return SecurityDefense()

defense = get_defense()

# ---------------------------------------------------------------------------
# Session bootstrap
# ---------------------------------------------------------------------------

if "session_id" not in st.session_state:
    st.session_state.session_id = defense.new_session_id()

# Per-session encryption key — generated fresh, lives in RAM only
if "encryptor" not in st.session_state:
    st.session_state.encryptor = ChatEncryptor()

if "messages" not in st.session_state:
    # Each entry: {"role": str, "content": <Fernet-encrypted ciphertext>}
    st.session_state.messages = []

if "blocked_count" not in st.session_state:
    st.session_state.blocked_count = 0

# ---------------------------------------------------------------------------
# Helpers — encrypt/decrypt via the session encryptor
# ---------------------------------------------------------------------------

def store_message(role: str, plaintext: str) -> None:
    """Encrypt plaintext and append to session message history."""
    ciphertext = st.session_state.encryptor.encrypt(plaintext)
    st.session_state.messages.append({"role": role, "content": ciphertext})


def plaintext_messages() -> list[dict]:
    """Return decrypted message list for display and OpenAI calls."""
    out = []
    for m in st.session_state.messages:
        try:
            text = st.session_state.encryptor.decrypt(m["content"])
        except ValueError:
            text = "[encrypted — could not decrypt]"
        out.append({"role": m["role"], "content": text})
    return out

# ---------------------------------------------------------------------------
# Page layout
# ---------------------------------------------------------------------------

st.title("💬 Chatbot")
st.write(
    "This is a simple chatbot that uses OpenAI's GPT-3.5 model to generate responses. "
    "To use this app, you need to provide an OpenAI API key, which you can get "
    "[here](https://platform.openai.com/account/api-keys). "
    "You can also learn how to build this app step by step by "
    "[following our tutorial](https://docs.streamlit.io/develop/tutorials/llms/build-conversational-apps)."
)

# ── Security status sidebar ────────────────────────────────────────────────
with st.sidebar:
    st.header("Security Status")

    violations = defense.run_integrity_check()
    if violations:
        for v in violations:
            sev = v.get("severity", "WARNING")
            icon = "🔴" if sev == "CRITICAL" else "🟡"
            st.warning(f"{icon} **{sev}** — `{v['file']}` was {v['change']}")
    else:
        st.success("✅ File integrity OK")

    enc = st.session_state.encryptor
    st.success(f"✅ Chat encrypted (AES-128 Fernet)")
    st.caption(f"Session key prefix: `{enc.key[:6].decode()}…`")
    st.caption(f"Messages stored: {len(st.session_state.messages)} (all ciphertext)")

    st.caption(f"Defense System v{SecurityDefense.VERSION} active")
    if st.session_state.blocked_count:
        st.info(f"🛡 {st.session_state.blocked_count} message(s) blocked this session")

# ---------------------------------------------------------------------------
# API key input & validation
# ---------------------------------------------------------------------------

openai_api_key = st.text_input("OpenAI API Key", type="password")

if not openai_api_key:
    st.info("Please add your OpenAI API key to continue.", icon="🗝️")
    st.stop()

valid, key_error = defense.validate_api_key(openai_api_key)
if not valid:
    st.error(f"Invalid API key: {key_error}")
    st.stop()

client = OpenAI(api_key=openai_api_key)

# ---------------------------------------------------------------------------
# Chat history display — decrypt each message before rendering
# ---------------------------------------------------------------------------

for msg in plaintext_messages():
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])

# ---------------------------------------------------------------------------
# User input — validated, then encrypted before storage
# ---------------------------------------------------------------------------

if prompt := st.chat_input("What is up?"):
    allowed, clean_prompt, error_msg = defense.validate_request(
        st.session_state.session_id, prompt
    )

    if not allowed:
        st.session_state.blocked_count += 1
        st.error(f"🛡 {error_msg}")
        st.stop()

    # Encrypt and store the user message
    store_message("user", clean_prompt)
    with st.chat_message("user"):
        st.markdown(clean_prompt)

    # Decrypt full history to send to OpenAI (plaintext required by API)
    stream = client.chat.completions.create(
        model="gpt-3.5-turbo",
        messages=plaintext_messages(),
        stream=True,
    )

    with st.chat_message("assistant"):
        response = st.write_stream(stream)

    # Encrypt and store the assistant response
    store_message("assistant", response)
