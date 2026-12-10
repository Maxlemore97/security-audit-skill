---
language: Ruby
aliases: [Ruby, Ruby (ERB), .rb, .erb, .rake, .ru, .gemspec, .haml, .slim, .jbuilder, Gemfile, Gemfile.lock, Rakefile]
frameworks: [Ruby on Rails, Sinatra, Rack, Hanami, Grape, Roda, ActiveRecord, Sequel, Devise, Pundit, CanCanCan, Action Policy, Sidekiq, ERB/Erubi, Haml, Slim]
---

# Ruby - security profile

> **Note:** version-specific facts (defaults, API availability, support dates) were written without a live check — verify them against the project's dependency versions before relying on them.

## Conventions & tooling
- Manifests: `Gemfile`/`Gemfile.lock`, `.ruby-version`/`ruby "x.y"` in Gemfile, `*.gemspec`, `Rakefile`, `config.ru` (Rack), `.rubocop.yml`, `config/brakeman.yml`, `config/brakeman.ignore` (review every ignored warning).
- Rails layout: `app/controllers` (`ApplicationController` filters), `app/models`, `app/views` (`*.html.erb`, `.haml`, `.slim`), `app/policies` (Pundit), `app/models/ability.rb` (CanCanCan), `config/routes.rb`, `config/application.rb`, `config/environments/production.rb` (`force_ssl`, `hosts`, `consider_all_requests_local`), `config/initializers/` (`content_security_policy.rb`, `filter_parameter_logging.rb`, `cors.rb`, `session_store.rb`, `devise.rb`), `config/credentials.yml.enc` + `config/master.key`, `db/schema.rb`, `lib/tasks/*.rake`. Sinatra: `app.rb`, `config.ru`, `views/`.
- Commands: `bin/rails test` / `bundle exec rspec`, `bin/rails routes` (routes→controller#action), `bundle exec rubocop` (with `rubocop-rails`), `bin/brakeman` / `bundle exec brakeman -A -w2 --no-pager` (offline Rails SAST; bundled by default in Rails 7.2+ apps), `bundle exec bundle-audit check` (`--update` fetches ruby-advisory-db → online), `bundle outdated`.
- Versions: Ruby ≤ 3.2 EOL (3.2 ended Mar 2026); Rails versions outside rubyonrails.org/maintenance (≤ 7.1) get no security fixes. Rails 8 adds `params.expect` and an authentication generator; 7.2+ `rate_limit`.

## Sources (untrusted input)
- Rails: `params[...]` (path + query + body merged; values may be String, Array or Hash), `request.headers`, `request.env`, `request.raw_post`/`request.body`, `cookies[...]` (plain cookies are user-editable; `cookies.signed/encrypted` are tamper-proof), `request.host`, `request.referer`, `request.remote_ip` (depends on `trusted_proxies`), uploads (`ActionDispatch::Http::UploadedFile#original_filename`/`content_type` client-controlled), ActiveStorage direct uploads, ActionCable channel params, webhooks, ActiveJob/Sidekiq arguments.
- Sinatra/Rack: `params`, `request.body`, `env['HTTP_*']`, `env['QUERY_STRING']`; Grape `params`/`declared(params)`.
- CLI/infra: `ARGV`, `ENV`, `STDIN`/`gets`, files, Redis/queue payloads, DB rows (second-order).

## Input validation
- Strong parameters: `params.require(:user).permit(:name, :email)` / Rails 8 `params.expect(user: [:name, :email])` (400 on wrong shape); `params.permit!`, `params.to_unsafe_h`, `params.to_unsafe_hash` → flag.
- Type confusion (`?id[]=1`, `user[role]=admin`, JSON objects where strings expected) → `params.expect`, `.to_s`, `Integer(x, exception: false)`, schema validation (`dry-validation`, Grape `requires … type:`).
- Regex validation with `^`/`$` (line anchors → multiline bypass) → `\A`/`\z`; Rails `validates :x, format:` raises unless `multiline: true` when `^`/`$` used.
- ReDoS: Ruby 3.2+ match cache mitigates many cases → also set `Regexp.timeout = 1.0` (3.2+) and avoid `Regexp.new(params[:q])` (→ `Regexp.escape`).
- Model validations are not authorization and are racy for uniqueness (see Concurrency).
- `to_sym`/`constantize`/`send` on input → see Code evaluation.

## SQL / NoSQL
- ActiveRecord dangerous with interpolation/concatenation: `where("name = '#{params[:n]}'")`, `find_by_sql("… #{x}")`, `order(params[:sort])`/`reorder`, `pluck(params[:col])`, `select("#{x}")`, `group`, `having`, `joins("… #{x}")`, `from`, `lock(x)`, `calculate`/`sum(params[:col])`, `update_all("… #{x}")`, `delete_by`/`destroy_by` with strings, `exists?(params[:id])` with hash/array params, `connection.execute/select_all/exec_query("… #{x}")`, `Arel.sql(user_input)` (rails-sqli.org catalogue).
- Safe: `where(name: x)`, `where("name = ?", x)`, `where("name = :n", n: x)`, `find_by(name: x)`, `where("title LIKE ?", "%#{Model.sanitize_sql_like(x)}%")`, `sanitize_sql_array(["… ?", x])`, `exec_query(sql, "q", [bind])`; ORDER/columns via allowlist (`%w[name created_at].include?(col) ? col : "id"`, `order(col.to_sym => dir == "asc" ? :asc : :desc)` after allowlist), `connection.quote_column_name`.
- Rails ≥ 6 raises on raw SQL in `order`/`pluck` unless wrapped in `Arel.sql` → `Arel.sql(params…)` is a red flag.
- Sequel: `DB["… #{x}"]`, `Sequel.lit("… #{x}")` → `DB["… ?", x]`, `where(name: x)`.
- Mongoid: `where(params[:filter])`/`find_by(params[:q])` with hashes allows `$ne`/`$where`/`$regex` → permit scalars only.

## OS command execution
- Shell-string forms: `` `cmd #{x}` ``, `%x(…)`, `system("cmd #{x}")`, `exec("…")`, `spawn("…")`, `IO.popen("cmd #{x}")`, `Open3.capture2/capture2e/capture3/popen3("cmd #{x}")` → multi-argument/array forms (no shell): `system("convert", src, dst)`, `Open3.capture3("git", "log", "--", path)`, `IO.popen(["cmd", arg])`; `Shellwords.escape` only if a shell is unavoidable; `--` against option injection.
- `Kernel#open(user)`/`open("|cmd")`, `IO.read/IO.readlines/IO.write/IO.foreach(user)` (leading `|` spawns a process; deprecated in 3.3, removed in 4.0) → `File.open`/`File.read`.
- `send_file`/`File` APIs are not command sinks, but `open-uri`'s `URI.open`/`open` with user URL → see SSRF.
- grep: `` `[^`]*#\{ ``, `%x[(\[{]`, `\b(system|exec|spawn|popen|capture2e?|capture3|popen3)\b\s*\(?\s*["']`, `\bopen\(\s*params`.

## Code evaluation / expression languages / templates (SSTI)
- `eval`, `instance_eval(str)`, `class_eval(str)`, `module_eval(str)`, `binding.eval`, `ERB.new(user_string).result` → no evaluation of input.
- Reflection with input: `send(params[:m])`, `public_send`, `try(params[:m])`, `method(params[:m]).call`, `Object.const_get(x)`, `params[:type].constantize`/`safe_constantize` (instantiates arbitrary classes) → allowlist (`ALLOWED = %w[a b].freeze`).
- SSTI/dynamic render: `render inline: params[:tpl]`, `render params[:template]`, `render file: …`, `render template: "…#{x}"`, `render partial: params[:p]` → fixed templates/allowlist; user-authored templates → Liquid (designed for untrusted templates) with resource limits.
- `Regexp.new(params[:q])` → `Regexp.escape` + timeout.

## Deserialization
- `Marshal.load`/`Marshal.restore` on untrusted bytes (RCE via gadget chains) → JSON.
- YAML: `YAML.unsafe_load`, `Psych.unsafe_load`, `YAML.load` on Psych < 4 (Ruby ≤ 3.0), broad `permitted_classes:` → `YAML.safe_load(x, permitted_classes: [Date], aliases: false)` (Ruby 3.1+/Psych 4 `YAML.load` is safe_load).
- `Oj.load(x)` (default `:object` mode creates arbitrary objects) → `Oj.load(x, mode: :strict)`/`Oj.safe_load`; `JSON.load(x)` (may honour `json_class`/create_additions) → `JSON.parse(x)`; `Ox.load(x, mode: :object)`/`Ox.parse_obj` → `:generic`/`:hash`.
- Rails cookie serializer `:marshal`/`:hybrid` (legacy apps) → `:json` (`config.action_dispatch.cookies_serializer`); `MessageVerifier`/`MessageEncryptor` with `serializer: Marshal`, `config.active_support.message_serializer = :json_allow_marshal` → `:json`/`:message_pack`; leaked `secret_key_base` + Marshal = RCE.
- `serialize :col` with YAML: `ActiveRecord.use_yaml_unsafe_load = true` → remove; prefer `serialize :col, coder: JSON`.
- Caches/sessions in Redis/Memcached use Marshal → backends must not be writable by untrusted parties; DRb (`DRb.start_service`) exposed → never on untrusted networks.

## XML parsing (XXE)
- Nokogiri: default `DEFAULT_XML` (RECOVER | NONET, no NOENT) is safe → flag `Nokogiri::XML(x) { |c| c.noent }`, `c.dtdload`, `c.huge`, `ParseOptions::NOENT|DTDLOAD|DTDATTR`; keep Nokogiri current (bundled libxml2).
- REXML: entity expansion limits (`REXML::Security.entity_expansion_limit`); keep the `rexml` gem current (multiple 2024 DoS fixes).
- LibXML-Ruby `Options::NOENT`, `XML.default_substitute_entities = true` → off. Ox `:object` mode → see Deserialization.
- Rails XML params parsing (`actionpack-xml_parser` gem) → avoid unless needed. SAML: keep `ruby-saml` current (critical signature-wrapping CVEs in 2024–2025; ≥ 1.18).

## Output encoding / XSS
- ERB/ActionView auto-escapes `<%= x %>`; dangerous: `<%== x %>`, `raw(x)`, `x.html_safe`, `safe_join` with `html_safe` parts, `content_tag(:div, x.html_safe)`, `render html: x.html_safe`, `render inline:`, `"…#{x}…".html_safe` in helpers → escape or `sanitize(x, tags: %w[b i a], attributes: %w[href])` (rails-html-sanitizer, keep current); `strip_tags` is not attribute-safe.
- URL attributes: `link_to name, params[:url]`/`user.website` (`javascript:`/`data:`) → scheme allowlist (`URI.parse(u).scheme.in?(%w[http https])`).
- JS context: `<script>var d = <%= raw @obj.to_json %>;</script>` → `json_escape(@obj.to_json)` or `data-` attributes (`tag.div data: { x: @x }`); `escape_javascript`/`j` for JS strings; `ActiveSupport.escape_html_entities_in_json` (default true) must stay on.
- Haml `!=`/`!`, Slim `==`, Sinatra ERB (not escaped by default) → Sinatra `set :erb, escape_html: true` or `Rack::Utils.escape_html(x)`/`ERB::Util.h`.
- Markdown: Redcarpet without `filter_html`/`escape_html`/`safe_links_only`, Commonmarker/Kramdown `unsafe` options → safe modes + sanitize.
- `send_data(user_content, type: 'text/html', disposition: 'inline')` → `disposition: 'attachment'`, explicit safe type.
- Open redirect: `redirect_to params[:url]`, `redirect_to x, allow_other_host: true` → path allowlist; keep `raise_on_open_redirects = true` (Rails 7.0+ defaults); `redirect_back` uses Referer → `fallback_location` + validation.

## Files & paths (traversal, upload)
- `send_file(params[:path])`, `send_file "#{base}/#{params[:f]}"`, `File.read/File.open/IO.read(Rails.root.join("files", params[:f]))` (`join` with absolute arg replaces base; `..` not removed), `render file:` → ID→path lookup, `File.basename` + allowlist, or `File.expand_path(name, base)` + `start_with?(base + File::SEPARATOR)` (`File.realpath` for symlinks).
- `send_file` with user-influenced `type:`/inline disposition → `attachment` + fixed type.
- ActiveStorage: no content-type/size validation by default → validate (`content_type`, `byte_size`; `active_storage_validations` gem); serve user files as `disposition: :attachment`; keep `content_types_to_serve_as_binary` (SVG etc.) and narrow `content_types_allowed_inline`.
- CarrierWave `extension_allowlist`/`content_type_allowlist` (denylists removed), Shrine `validation_helpers`; `original_filename` → sanitized/random name (`ActiveStorage::Filename#sanitized`); never store under `public/` with executable/HTML types.
- Archives (`rubyzip`, `minitar`, `Gem::Package`): entry names with `..`/absolute/symlinks → validate before extracting; cap sizes (`Zip.validate_entry_sizes = true`).
- `Dir.glob(params[:pattern])`, `FileUtils.rm_rf(path_with_input)`, `File.chmod(0777, …)` → allowlist/`0640`; tempfiles via `Tempfile`/`Dir.mktmpdir`.

## Outbound requests (SSRF)
- `URI.open(params[:url])`, `open(url)` with `require 'open-uri'`, `Net::HTTP.get(URI(x))`, HTTParty `get(x)`, Faraday, `RestClient.get(x)`, Excon, Typhoeus, `Down.download(x)`, CarrierWave `remote_*_url`, ActiveStorage `attach(io: URI.open(x))` → scheme/host allowlist, resolve-and-block private/loopback/link-local/metadata addresses (`ssrf_filter` gem or connect to vetted IP), disable or re-validate redirects, `open_timeout`/`read_timeout`, size caps (`Down` `max_size:`).
- TLS disabled: `http.verify_mode = OpenSSL::SSL::VERIFY_NONE`, Faraday `ssl: { verify: false }`, `RestClient … verify_ssl: false`, HTTParty `verify: false`, `Excon.defaults[:ssl_verify_peer] = false`, reassigning `OpenSSL::SSL::VERIFY_PEER` → remove; private CAs via `ca_file`/`cert_store`.

## Cryptography & randomness
- `rand`, `Random.rand`, `Random.new(seed)`, `Array#sample`/`shuffle`, `Time.now.to_i`/`Digest::MD5.hexdigest(email + time)` for tokens → `SecureRandom.hex(32)`, `SecureRandom.urlsafe_base64(32)`, `SecureRandom.uuid`, `SecureRandom.random_number`; Rails `has_secure_token`, `generates_token_for` (7.1+), `signed_id`, `MessageVerifier`.
- `Digest::MD5`/`Digest::SHA1` for integrity/signatures → `OpenSSL::HMAC.hexdigest("SHA256", key, data)`; comparisons with `==` → `ActiveSupport::SecurityUtils.secure_compare`/`Rack::Utils.secure_compare`/`OpenSSL.fixed_length_secure_compare`.
- `OpenSSL::Cipher.new('aes-256-ecb'|'des-…'|'rc4')`, CBC without MAC, fixed `cipher.iv`, missing `random_iv`, GCM without tag verification or with truncated `auth_tag` → `aes-256-gcm` + `cipher.random_iv` + `auth_data` + 16-byte tag check; or `ActiveSupport::MessageEncryptor` (AES-256-GCM), Active Record Encryption (`encrypts :ssn`), `rbnacl`.
- `OpenSSL::PKey::RSA#public_encrypt` (PKCS#1 v1.5) → `encrypt(data, rsa_padding_mode: "oaep")`; RSA ≥ 2048.

## Password hashing
- `Digest::SHA256.hexdigest(pw)`, MD5, homegrown salt/pepper schemes → `has_secure_password` (bcrypt; rejects passwords > 72 bytes) / `BCrypt::Password.create(pw)` + `BCrypt::Password.new(hash).is_password?(pw)`; Devise `config.stretches` ≥ 12 outside test (+ optional `config.pepper`); `argon2` gem (Argon2id).
- Login endpoints without throttling → Rails 7.2+ `rate_limit to: 10, within: 3.minutes, only: :create`, `rack-attack`, Devise `:lockable`.

## Sessions, cookies & tokens (JWT)
- Default `CookieStore` (encrypted, signed with `secret_key_base`) cannot be revoked server-side (replay after logout) → `reset_session` on login (fixation) and logout; keep data minimal; use server-side store (`activerecord-session_store`, Redis) or a `Session` model (Rails 8 auth generator) when revocation matters.
- Cookie flags: `config.session_store :cookie_store, key: '_app_session', secure: true, httponly: true, same_site: :lax, expire_after: …`; `config.force_ssl = true` (Secure cookies + HSTS; default in generated production.rb since 7.1).
- Plain `cookies[:user_id] = id` trusted for auth → `session[:user_id]` or `cookies.encrypted`/`cookies.signed`.
- Devise: `paranoid = true` (enumeration), `:lockable`, `:timeoutable`, `expire_all_remember_me_on_sign_out = true`, `sign_out_via = :delete`; `secret_key` from credentials.
- ruby-jwt: `JWT.decode(t, nil, false)` / verify disabled → `JWT.decode(t, key, true, { algorithm: 'RS256', iss: ISS, verify_iss: true, aud: AUD, verify_aud: true })` (explicit algorithm; `exp` checked by default); weak/hard-coded HMAC secret. `devise-jwt` revocation strategy (`JTIMatcher`/`Denylist`) not `Null`. Doorkeeper: `hash_token_secrets`, PKCE.

## Authentication & access control mechanisms
- Authentication filters: `before_action :authenticate_user!` (Devise) / Rails 8 `Authentication` concern (`allow_unauthenticated_access`) in `ApplicationController`; every `skip_before_action :authenticate_user!`, `allow_unauthenticated_access`, `only:` lists (new actions unprotected) → deny-by-default with explicit `except`/allow.
- Authorization: Pundit `authorize @post` + `policy_scope(Post)` with `after_action :verify_authorized`/`verify_policy_scoped`; CanCanCan `load_and_authorize_resource`, `authorize! :update, @post`, `accessible_by(current_ability)`; Action Policy `authorize!`.
- IDOR: `Post.find(params[:id])` → `current_user.posts.find(params[:id])` / `policy_scope(Post).find(…)`.
- Mass assignment: `permit(:role, :admin, :user_id, :account_id)`, `permit!`, `update(params.to_unsafe_h)`, `accepts_nested_attributes_for` exposing privileged associations → permit only user-editable attributes.
- Routes: `match '…', via: :all`/`:get` for state-changing actions (CSRF bypass), legacy wildcard `':controller(/:action(/:id))'` → explicit verbs/resources.
- Host/IP: `config.hosts` (HostAuthorization; DNS rebinding/Host poisoning) set in production; `request.remote_ip` relies on `config.action_dispatch.trusted_proxies`.
- Admin/ops engines mounted without auth: `Sidekiq::Web`, `MissionControl::Jobs`, `GoodJob::Engine`, `PgHero::Engine`, `RailsAdmin`, `ActiveAdmin`, `letter_opener_web` → `authenticate :user, ->(u) { u.admin? } do mount … end` / constraints.
- Sinatra: `before '/admin/*' do halt 401 unless admin? end` (pattern coverage), `Rack::Auth::Basic` with `Rack::Utils.secure_compare`.

## CSRF / CORS / security headers
- `protect_from_forgery with: :exception` (default in `ActionController::Base`); `skip_forgery_protection`, `skip_before_action :verify_authenticity_token`, `protect_from_forgery … with: :null_session` on cookie-authenticated controllers, `ActionController::API` + cookie auth without CSRF → restore protection; `csrf_meta_tags` in layouts for JS/Turbo; state changes via GET.
- Sinatra/Rack: `rack-protection` defaults omit token CSRF → `use Rack::Protection::AuthenticityToken`; `set :sessions, secret: ENV.fetch('SESSION_SECRET')` (≥ 64 random bytes).
- CORS (`rack-cors`): `origins '*'` with `credentials: true`, `origins /.*/` or unanchored regexes → explicit origins.
- Headers: Rails default headers (`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`) not removed from `config.action_dispatch.default_headers`; CSP initializer commented out by default → enable with nonces (`content_security_policy_nonce_generator`); `force_ssl` for HSTS; `secure_headers` gem for non-Rails.

## Error handling & logging
- `config.consider_all_requests_local = true` in production → false; `config.action_dispatch.show_exceptions` misuse; `web-console`/`better_errors` outside the `:development` group (remote console) → dev-only; Sinatra `set :show_exceptions, true`/`:dump_errors` in production.
- `rescue => e; render json: { error: e.message, backtrace: e.backtrace }` → generic message, log server-side; `rescue Exception` swallowing security failures.
- Logging secrets: incomplete `filter_parameters` (defaults: `:passw, :email, :secret, :token, :_key, :crypt, :salt, :certificate, :otp, :ssn, :cvv, :cvc`) → add app-specific fields; `logger.info(params.inspect)`/`request.headers.to_h`; `self.filter_attributes` for model `inspect`; log injection via CR/LF → structured JSON logs (Lograge).

## Secrets & configuration
- Committed `config/master.key`, `config/credentials/*.key`, `.env`, `RAILS_MASTER_KEY` in CI files → remove and rotate; use `Rails.application.credentials.dig(:service, :key)`/ENV.
- Hard-coded secrets in initializers (`Stripe.api_key = 'sk_live_…'`, `Devise.secret_key = '…'`), `config/database.yml` passwords, legacy `config/secrets.yml` (removed in 7.2) → credentials/ENV.
- `secret_key_base` shared across environments or weak; Active Record Encryption keys in plaintext config.
- Production config: `config.hosts` empty, `config.force_ssl` off, `config.action_mailer.default_url_options[:host]` from request (reset-link poisoning) → fixed host.

## Concurrency
- Multi-threaded Puma/Sidekiq: class variables (`@@x`), globals (`$x`), class-level `@memo ||=`, mutable constants mutated per request → `ActiveSupport::CurrentAttributes` (`Current.user`, auto-reset), `# frozen_string_literal: true`, `.freeze`; avoid `Thread.current` leaks between requests.
- Check-then-act on balances/stock/coupons (`if acct.balance >= amt; acct.update(balance: acct.balance - amt)`) → `acct.with_lock { … }`, `lock.find`, optimistic locking (`lock_version`), atomic `update_counters`/`UPDATE … WHERE balance >= ?`.
- `validates :x, uniqueness: true` and `find_or_create_by` race → unique DB index + `create_or_find_by`/rescue `RecordNotUnique`.
- Non-idempotent Sidekiq/ActiveJob jobs retried → idempotency keys.

## Memory safety / native interop
- Ruby code is memory-safe; native gems (`nokogiri`, `pg`, `mysql2`, `ffi`, `bcrypt`, `puma`) carry C risks → keep updated; C extensions in repo (`ext/`, `extconf.rb`) → c-cpp profile.
- `Fiddle`/`FFI` with input-controlled library names, symbols or pointers → allowlist/no input.
- DoS: deeply nested params (Rack `param_depth_limit`), multipart part limits, `String#*`/`Integer#**`/`BigDecimal(user)` with huge values, `to_sym` on unbounded input in old Rubies → bounds; keep Rack current (frequent parser DoS fixes).

## Dependency & build security
- `bundle-audit check --update` / `bundle exec bundler-audit` (ruby-advisory-db), `bundle outdated --strict`; `Gemfile.lock` committed; `BUNDLE_FROZEN=true`/`bundle config set deployment true` in CI/Docker; `BUNDLE_WITHOUT="development:test"`.
- `source 'http://…'` → HTTPS; multiple global `source`s (dependency confusion) → scoped `source "https://gems.internal" do … end`; `git:`/`github:` gems without `ref:`/`tag:` → pin.
- Native extensions and `extconf.rb` run code at install; typosquats/hijacked versions (historic `rest-client` 1.6.13, `strong_password` 0.0.7) → review unfamiliar gems in the lockfile.
- EOL Ruby/Rails/Rack versions → upgrade (Brakeman reports EOL Rails/Ruby).
