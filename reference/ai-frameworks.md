# AI frameworks: security-relevant APIs

Companion to `checklists/17-llm-and-agents.md` (module AI) `[added]`. Lists, per SDK or framework,
where prompts are built, how tools are defined, how structured output is produced, how models are
loaded and how MCP servers authenticate.

> **Versions first.** These APIs change between major (and sometimes minor) versions: options are
> renamed, defaults flip, whole agent layers move packages. Before reporting that an option is
> missing or a default is unsafe, read the installed version from the lockfile
> (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`,
> `requirements*.txt`) and check that version's documentation. Names below were current in late
> 2026; treat them as search terms, not as proof. If the version cannot be determined, mark the
> check `not_verified` rather than `fail`.

## OpenAI SDKs (`openai` Python, `openai` Node)

- **Prompt assembly:** `client.responses.create(input=…, instructions=…)`,
  `client.chat.completions.create(messages=[…])`. Check which roles (`system`, `developer`, `user`,
  `assistant`, `tool`) can come from the request (AI-10).
- **Tools:** `tools=[{"type": "function", "name"/"function": …, "parameters": <JSON schema>}]`;
  arguments arrive as a JSON string (`tool_call.function.arguments` or `output[].arguments`) and must
  be validated in the handler (AI-09). Hosted tools (code interpreter, file search, web search)
  run at the provider (AI-03, AI-15).
- **Structured output:** `responses.parse(text_format=Model)`, `chat.completions.parse(response_format=Model)`;
  `strict: true` enforces shape only. `{"type": "json_object"}` has no schema.
- **Data retention:** Responses `store` defaults to true; `store=False` for personal data (AI-15).
  Files, vector stores, assistants/threads and fine-tunes keep data provider-side.
- **Client exposure:** Node `dangerouslyAllowBrowser: true` (AI-04). Realtime: ephemeral client
  secrets instead of the API key.
- **Agents SDK (`openai-agents` / `@openai/agents`):** `Agent(tools=…, handoffs=…)`,
  `Runner.run(…, max_turns=…)`, `RunContextWrapper` for server-bound identity (AI-07), guardrails,
  run state serialisation for human approval (keep server-side, AI-10).

## Anthropic SDKs (`anthropic` Python, `@anthropic-ai/sdk`)

- **Prompt assembly:** `client.messages.create(system=…, messages=[…])`; only `user`/`assistant`
  roles in `messages`, the system prompt is a separate parameter: check it is never request-supplied.
- **Tools:** `tools=[{"name", "description", "input_schema"}]`; `tool_use` blocks carry `input` as
  an object (still unvalidated, AI-09); results go back as `tool_result` blocks. Server tools (web
  search, code execution, web fetch) run at the provider.
- **Structured output:** tool `input_schema` with forced `tool_choice`, or the SDK's structured-output
  helpers in recent versions; validate with pydantic/zod anyway.
- **Truncation:** `stop_reason == "max_tokens"` means cut-off JSON (AI-09 fail-closed).
- **Client exposure:** `dangerouslyAllowBrowser: true` adds `anthropic-dangerous-direct-browser-access` (AI-04).
- **Claude Agent SDK (`claude_agent_sdk` / `@anthropic-ai/claude-agent-sdk`):** `permissionMode`
  (`bypassPermissions` = no gate), `allowedTools`/`disallowedTools`, `canUseTool` callback and
  `PreToolUse` hooks as deterministic gates, sandbox settings (AI-02, AI-03).

## Google (`google-genai` Python, `@google/genai`)

- **Prompt assembly:** `client.models.generate_content(model=…, contents=…, config={"system_instruction": …})`.
- **Tools:** `config.tools=[types.Tool(function_declarations=[…])]`; Python automatic function calling
  executes Python callables directly from model output: check which functions are passed (AI-08).
- **Structured output:** `response_mime_type="application/json"` + `response_schema`/`response_json_schema`.
- **Client exposure:** API keys (`AIza…`) in web/mobile code; Firebase AI Logic with App Check is the
  intended client path (AI-04). Live API: ephemeral tokens.
- The older `google-generativeai` package is deprecated; note it under CFG-10 if still used.

## Vercel AI SDK (`ai`, `@ai-sdk/*`)

- **Prompt assembly:** `generateText`/`streamText({ system, messages | prompt })`. With `useChat` the
  client sends the whole `messages` array; `convertToModelMessages(body.messages)` forwards it
  (AI-10).
- **Tools:** `tool({ description, inputSchema: z.object(…), execute })` (older versions: `parameters`).
  The schema is validated by the SDK before `execute`, semantics are not.
- **Approval:** option name differs by version (`needsApproval` in v6, `toolApproval` in later docs);
  approvals from the client must be bound/signed (`experimental_toolApprovalSecret` in versions that
  have it) (AI-02, AI-10).
- **Step limits:** `maxSteps` (v4) → `stopWhen: stepCountIs(n)` (v5/v6) → `isStepCount` (later docs).
  Missing stop condition with tools = AI-14. `abortSignal` for disconnects.
- **Structured output:** `generateObject`/`streamObject` or `Output.object({ schema })` depending on version.
- **Server context:** `experimental_context` (or equivalent) to pass the principal into tools (AI-07).
- **Tests:** `MockLanguageModelV*` from `ai/test` (AI-20).

## LangChain / LangGraph (Python `langchain*`, JS `@langchain/*`)

- **Prompt assembly:** `ChatPromptTemplate.from_messages([...])`, partials, `hub.pull("owner/prompt")`
  (pin a commit, AI-18). `MessagesPlaceholder` filled from request data = AI-10.
- **Tools:** `@tool`, `StructuredTool`, `BaseTool`; toolkits (`SQLDatabaseToolkit`,
  `FileManagementToolkit(root_dir=…, selected_tools=…)`, `RequestsToolkit(allow_dangerous_requests=…)`,
  `ShellTool`) (AI-08).
- **Agents:** v1 `create_agent(…, middleware=[…])` with `HumanInTheLoopMiddleware(interrupt_on=…)`;
  legacy `AgentExecutor(max_iterations=…, max_execution_time=…)`; LangGraph `recursion_limit`,
  `interrupt()` / `Command(resume=…)` and `thread_id` in `config["configurable"]` (AI-02, AI-10,
  AI-14). Runtime context (`runtime.context`, `config`) carries server-bound identity (AI-07).
- **Known-dangerous helpers (AI-01, AI-03):** `LLMMathChain` (CVE-2023-29374), `PALChain`,
  `PythonREPLTool`, `PythonAstREPLTool`, `create_pandas_dataframe_agent(allow_dangerous_code=True)`,
  `create_csv_agent`, `SQLDatabaseChain`, `create_sql_agent`, `langchain_experimental.*`.
- **Deserialization (AI-05):** `FAISS.load_local(…, allow_dangerous_deserialization=True)`,
  `langchain_core.load.load/loads` on untrusted data (CVE-2025-68664, `secrets_from_env`; fixed
  langchain-core 0.3.81 / 1.2.5).
- **Retrieval (AI-12):** `as_retriever(search_kwargs={"filter": …})`, `RunnableWithMessageHistory`
  session ids, `set_llm_cache(RedisSemanticCache(…))`.
- **Telemetry (AI-15):** `LANGSMITH_TRACING`/`LANGCHAIN_TRACING_V2`, `set_debug(True)`, `verbose=True`.
- **Tests (AI-20):** `FakeListChatModel`, `GenericFakeChatModel`.

## LlamaIndex (`llama_index`, `llamaindex` TS)

- **Prompt assembly:** `PromptTemplate`, query engine `text_qa_template`, chat engines with memory.
- **Tools/agents:** `FunctionTool.from_defaults(fn)`, `QueryEngineTool`, `FunctionAgent`/`ReActAgent`
  (`max_iterations` or workflow timeouts, AI-14).
- **Known-dangerous helpers (AI-01):** `PandasQueryEngine` (CVE-2023-39662, evaluates model code),
  `NLSQLTableQueryEngine` / text-to-SQL retrievers on write-capable connections.
- **Retrieval (AI-12):** `MetadataFilters`/`ExactMatchFilter` on `as_retriever`/`as_query_engine`;
  check they come from the principal.
- **Persistence (AI-05):** `StorageContext.from_defaults(persist_dir=…)` / `load_index_from_storage`
  from writable or user-supplied directories; pickled docstores in some integrations.

## MCP SDKs

TypeScript `@modelcontextprotocol/sdk`, Python `mcp` (incl. `mcp.server.fastmcp.FastMCP`), standalone
FastMCP 2.x; Go, Java, C#, Ruby SDKs exist with similar concepts.

- **Server tools:** TS `server.registerTool(name, { inputSchema: z.object(…), outputSchema }, handler)`
  (older: `server.tool(…)`); Python `@mcp.tool()` (schema from type hints). Low-level
  `setRequestHandler(CallToolRequestSchema, …)` does no validation (AI-09). Tool annotations
  (`readOnlyHint`, `destructiveHint`) are hints, not controls (AI-17).
- **Server auth (AI-16):** TS `requireBearerAuth({ verifier, requiredScopes })`,
  `mcpAuthRouter`/Protected Resource Metadata; Python `FastMCP(…, token_verifier=…, auth=AuthSettings(…))`.
  Audience must equal the server's resource URI; no token passthrough to downstream APIs.
- **Transport (AI-16):** TS `StreamableHTTPServerTransport({ enableDnsRebindingProtection, allowedHosts, allowedOrigins })`,
  default-on from 1.24.0 (CVE-2025-66414); Python `TransportSecuritySettings(enable_dns_rebinding_protection=…, allowed_hosts=…)`,
  fixed in 1.23.0 (CVE-2025-66416). stdio servers are local-only.
- **Protocol versions:** 2025-06-18 / 2025-11-25 use `Mcp-Session-Id` (never authentication);
  2026-07-28 is stateless (state handles, bind to user) and deprecates Dynamic Client Registration.
- **Client side (AI-17):** `Client.listTools()` results feed the model: hash and re-approve on
  `notifications/tools/list_changed`; open OAuth URLs without a shell (CVE-2025-6514 in `mcp-remote`
  < 0.1.16); MCP Inspector < 0.14.1 (CVE-2025-49596) must not be exposed.

## Hugging Face `transformers`, `safetensors`, `huggingface_hub`, PyTorch

- **Model loading (AI-05):** `AutoModel*.from_pretrained(repo, trust_remote_code=…, revision=…, use_safetensors=…)`,
  `pipeline(…, trust_remote_code=…)`, `datasets.load_dataset(…, trust_remote_code=…)`,
  `SentenceTransformer(…)`. `trust_remote_code=True` runs repository Python code.
- **Safe format:** `safetensors.torch.load_file` / `safe_open`; data-only, no code execution.
- **Pickle paths:** `torch.load` defaults to `weights_only=True` since torch 2.6; CVE-2025-32434
  bypasses `weights_only=True` up to 2.5.1. Also `joblib`, `pickle`, `numpy.load(allow_pickle=True)`,
  Keras `load_model(safe_mode=False)`.
- **Pinning (AI-18):** `revision="<commit sha>"` on `from_pretrained` and `hf_hub_download`; tags and
  branches are mutable.
- **Remote inference:** `InferenceClient` sends prompts to a third party (AI-15).

## Other frameworks seen in audits

Semantic Kernel, AutoGen (`LocalCommandLineCodeExecutor` vs `DockerCommandLineCodeExecutor`),
smolagents (`CodeAgent` executor choice), CrewAI, LiteLLM (proxy: master/virtual keys, budgets),
Ollama/vLLM (`--trust-remote-code`, bind address). Apply the same questions: where is the prompt
built, which tools run with which identity, what executes model output, what is loaded from where.
