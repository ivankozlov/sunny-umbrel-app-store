(() => {
  "use strict";
  const root = document.getElementById("secure-root");
  if (!root) return;
  const error = document.getElementById("security-error");
  if (!window.isSecureContext || location.origin !== root.dataset.origin) {
    error.hidden = false;
    error.textContent = "Откройте приложение по настроенному HTTPS-адресу: " + root.dataset.origin;
    document.querySelectorAll("button,input,select,textarea").forEach(item => { item.disabled = true; });
    return;
  }
  const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
  const bytes = value => Uint8Array.from(atob(value.replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(value.length / 4) * 4,"=")), char => char.charCodeAt(0));
  const credentialJSON = credential => ({id: credential.id, rawId: b64(credential.rawId), type: credential.type, response: credential.response.attestationObject ? {clientDataJSON:b64(credential.response.clientDataJSON),attestationObject:b64(credential.response.attestationObject)} : {clientDataJSON:b64(credential.response.clientDataJSON),authenticatorData:b64(credential.response.authenticatorData),signature:b64(credential.response.signature),userHandle:credential.response.userHandle ? b64(credential.response.userHandle) : null}});
  const options = value => { const copy = structuredClone(value); copy.challenge = bytes(copy.challenge); for (const item of (copy.allowCredentials || copy.excludeCredentials || [])) item.id = bytes(item.id); if (copy.user) copy.user.id = bytes(copy.user.id); return copy; };
  const message = () => { error.hidden = false; error.textContent = "Операция не выполнена. Проверьте passkey и попробуйте ещё раз."; };
  const disable = (form, active) => form.querySelectorAll("button,input,select,textarea").forEach(item => { item.disabled = active; });
  const api = async (command, data) => { const response = await fetch("/api", {method:"POST", headers:{"Content-Type":"application/json","X-Sunny-CSRF":root.dataset.csrf}, body:JSON.stringify({command,data}), credentials:"same-origin", keepalive:command === "qr_dismiss"}); if (!response.ok) throw new Error("request denied"); return response.json(); };
  const signed = async (operation, payload, passphrase, canvas) => {
    const begin = await api("operation_begin", {operation,payload});
    const credential = await navigator.credentials.get({publicKey:options(begin.public_key)});
    const finish = api("operation_finish", Object.assign({challenge_id:begin.challenge_id,credential:credentialJSON(credential)}, passphrase ? {passphrase} : {}));
    return canvas ? showQRUntilFinish(canvas, payload.nonce, finish) : finish;
  };
  const nonce = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), value => value.toString(16).padStart(2,"0")).join("");
  const drawQR = (canvas, rows) => {
    if (!Array.isArray(rows) || rows.length < 21 || rows.length > 97 || rows.some(row => typeof row !== "string" || row.length !== rows.length || !/^[01]+$/.test(row))) throw new Error("invalid QR frame");
    const border = 4;
    // 280px stays inside the 296px content column at the narrowest supported layout.
    const scale = Math.max(1, Math.floor(280 / (rows.length + border * 2)));
    const size = (rows.length + border * 2) * scale;
    canvas.width = size; canvas.height = size;
    const context = canvas.getContext("2d", {alpha:false});
    context.imageSmoothingEnabled = false;
    context.fillStyle = "#fff"; context.fillRect(0, 0, size, size);
    context.fillStyle = "#000";
    rows.forEach((row, y) => [...row].forEach((bit, x) => { if (bit === "1") context.fillRect((x + border) * scale, (y + border) * scale, scale, scale); }));
    canvas.hidden = false;
  };
  const clearQR = canvas => { canvas.width = 1; canvas.height = 1; canvas.hidden = true; };
  let stopQR = () => {};
  addEventListener("pagehide", () => stopQR(true));
  const showQRUntilFinish = (canvas, value, finish) => {
    let active = true;
    let expired = false;
    let expiryTimer = 0;
    const cancel = canvas.closest("form").querySelector("[data-qr-dismiss]");
    const clear = () => { cancel.hidden = true; clearQR(canvas); };
    stopQR(true);
    stopQR = withdraw => {
      if (!active) return;
      active = false;
      clearTimeout(expiryTimer);
      clear();
      cancel.onclick = null;
      if (withdraw) api("qr_dismiss", {nonce:value}).catch(message);
    };
    cancel.disabled = false;
    cancel.onclick = () => stopQR(true);
    const expire = seconds => {
      clearTimeout(expiryTimer);
      expiryTimer = setTimeout(() => { expired = true; clear(); }, seconds * 1000);
    };
    const poll = async () => {
      if (!active) return;
      try {
        const requested = performance.now();
        const frame = await api("qr_frame", {nonce:value});
        if (!active) return;
        const remaining = frame.expires_in - (performance.now() - requested) / 1000;
        if (!frame.rows || !(remaining > 0) || expired) clear();
        else { expire(remaining); drawQR(canvas, frame.rows); cancel.hidden = false; }
      } catch (_) { if (active) clear(); }
      if (active) setTimeout(poll, 700);
    };
    poll();
    return finish.finally(() => stopQR());
  };
  const confirmed = (values, field) => !field || values[field] === "yes";
  if (document.getElementById("manual-running")) {
    // Refresh only the local page. Never replay a signed action or lose edits.
    const refresh = setTimeout(() => location.reload(), 8000);
    for (const event of ["input", "submit", "pointerdown", "keydown"]) {
      document.addEventListener(event, () => clearTimeout(refresh), {once:true});
    }
  }
  const legacy = (formData, values) => {
    const action = values.action;
    if (action === "configure") { if (!confirmed(values,"confirm_data_scope")) throw new Error("confirmation"); return ["operation", "configure", {telegram_api_id:values.telegram_api_id,telegram_api_hash:values.telegram_api_hash,vpn_subscription_url:values.vpn_subscription_url,openrouter_api_key:values.openrouter_api_key,openrouter_model:"anthropic/claude-opus-5.5",upload_host:values.upload_host,upload_port:values.upload_port,upload_user:"root",known_host:values.known_host,consent_expires_at:values.consent_expires_at}]; }
    if (action === "select_chats") { if (!confirmed(values,"confirm_lock")) throw new Error("confirmation"); return ["operation", "select_chats", {selection_id:values.selection_id,chat_ids:formData.getAll("chat_id")}]; }
    if (action === "activate_monitoring") { if (!confirmed(values,"confirm_activation")) throw new Error("confirmation"); return ["operation", "activate_monitoring", {}]; }
    if (action === "renew_consent") { if (!confirmed(values,"confirm_renew")) throw new Error("confirmation"); return ["operation", "renew_consent", {value:values.consent_expires_at,scope:values.consent_scope}]; }
    if (action === "extend_chats") { if (!confirmed(values,"confirm_extend")) throw new Error("confirmation"); return ["operation", "extend_chats", {value:values.extension_message_link}]; }
    if (action === "replace_vpn") { if (!confirmed(values,"confirm_vpn_replace")) throw new Error("confirmation"); return ["operation", "replace_vpn", {value:values.vpn_subscription_url}]; }
    if (action === "reset") { if (!confirmed(values,"confirm_reset")) throw new Error("confirmation"); return ["operation", "revoke_and_reset", {}]; }
    if (action === "ack_manual_revocation") { if (!confirmed(values,"confirm_manual_revocation")) throw new Error("confirmation"); return ["operation", "acknowledge_manual_revocation", {}]; }
    if (action === "send_code") return ["view", "send_code", values.phone];
    if (action === "submit_code") return ["view", "submit_code", values.code];
    if (action === "submit_password") return ["view", "submit_password", values.password];
    if (action === "resolve_chat_links") return ["view", "resolve_chat_links", values.chat_links.split(/\r?\n/).map(value => value.trim()).filter(Boolean)];
    if (action === "set_digest_rich") return ["view", "set_digest_rich", values.rich === "on"];
    if (action === "set_chat_display") return ["view", "set_chat_display", {chat_id:values.chat_id,emoji:values.emoji,kind:values.kind,short_name:values.short_name || null}];
    if (action === "run_now") return ["run", "run_now", {}];
    throw new Error("unknown action");
  };
  const completePasskeyAdd = async (result, name) => { if (!result.registration) return; const credential = await navigator.credentials.create({publicKey:options(result.registration.public_key)}); await api("registration_finish", {challenge_id:result.registration.challenge_id,credential:credentialJSON(credential),name}); };
  const submit = async (form, work) => { const formData = new FormData(form); disable(form,true); try { await work(formData); location.reload(); } catch (_) { message(); } finally { form.reset(); disable(form,false); } };
  document.querySelectorAll("form.secure-operation").forEach(form => form.addEventListener("submit", event => { event.preventDefault(); submit(form, async formData => { const values = Object.fromEntries(formData); const operation = form.dataset.operation; const passphrase = values.passphrase; delete values.passphrase; const isQR = operation === "telegram_relogin" && values.step === "qr";
    if (isQR) {
      values.nonce = nonce();
      return signed(operation, values, undefined, form.querySelector("canvas.qr-code"));
    }
    const payload = operation === "passkey_add" ? {} : (Object.keys(values).length ? values : {}); const result = await signed(operation,payload,passphrase); if (operation === "passkey_add") await completePasskeyAdd(result, values.name); }); }));
  document.querySelectorAll("form:not(.secure-operation):not(#bootstrap-form)").forEach(form => form.addEventListener("submit", event => { event.preventDefault(); submit(form, async formData => { const values = Object.fromEntries(formData); const [kind, action, payload] = legacy(formData, values); if (kind === "operation") await signed(action,payload); else if (kind === "view") await api("view_step", {command:action,value:payload}); else await api("run_now", {}); }); }));
  const bootstrap = document.getElementById("bootstrap-form"); if (bootstrap) bootstrap.addEventListener("submit", event => { event.preventDefault(); submit(bootstrap, async form => { const begin = await api("bootstrap_begin", {token:form.get("bootstrap_token")}); const credential = await navigator.credentials.create({publicKey:options(begin.public_key)}); await api("registration_finish", {challenge_id:begin.challenge_id,credential:credentialJSON(credential),name:form.get("name"),passphrase:form.get("passphrase"),confirm_migration:form.get("confirm_migration") === "yes"}); }); });
})();
