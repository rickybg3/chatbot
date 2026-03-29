import streamlit as st
from openai import OpenAI

from security import SecurityDefense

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

if "messages" not in st.session_state:
    st.session_state.messages = []

if "blocked_count" not in st.session_state:
    st.session_state.blocked_count = 0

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
# Chat history display
# ---------------------------------------------------------------------------

for message in st.session_state.messages:
    with st.chat_message(message["role"]):
        st.markdown(message["content"])

# ---------------------------------------------------------------------------
# User input — validated before forwarding to OpenAI
# ---------------------------------------------------------------------------

if prompt := st.chat_input("What is up?"):
    allowed, clean_prompt, error_msg = defense.validate_request(
        st.session_state.session_id, prompt
    )

    if not allowed:
        st.session_state.blocked_count += 1
        st.error(f"🛡 {error_msg}")
        st.stop()

    # Display and store the (sanitized) user message
    st.session_state.messages.append({"role": "user", "content": clean_prompt})
    with st.chat_message("user"):
        st.markdown(clean_prompt)

    # Generate a response using the OpenAI API
    stream = client.chat.completions.create(
        model="gpt-3.5-turbo",
        messages=[
            {"role": m["role"], "content": m["content"]}
            for m in st.session_state.messages
        ],
        stream=True,
    )

    with st.chat_message("assistant"):
        response = st.write_stream(stream)
    st.session_state.messages.append({"role": "assistant", "content": response})
