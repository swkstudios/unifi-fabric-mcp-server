/** Sanitizer models for the reviewed logging, storage and process-keyed MAC boundaries. */
private import python
private import semmle.python.ApiGraphs
private import semmle.python.dataflow.new.DataFlow
private import semmle.python.security.dataflow.CleartextLoggingCustomizations
private import semmle.python.security.dataflow.CleartextStorageCustomizations
private import semmle.python.security.dataflow.WeakSensitiveDataHashingCustomizations

// API graphs model external libraries; local imports need their actual variable binding.
// Bind a single Alias, so another member of the same import cannot become a sanitizer.
private predicate importedCall(DataFlow::CallCfgNode call, string moduleName, string member) {
  exists(Alias binding, Name function |
    binding.getValue().(ImportMember).getModule().(ImportExpr).getImportedModuleName() = moduleName and
    binding.getValue().(ImportMember).getName() = member and
    function = call.getFunction().asExpr() and
    function.getVariable() = binding.getAsname().(Name).getVariable() and
    not exists(Assign assign | assign.getATarget().(Name).getVariable() = function.getVariable()) and
    not exists(AugAssign assign | assign.getTarget().(Name).getVariable() = function.getVariable())
  )
}

// A variable name is not evidence of its contents. Require a single producer assignment.
private predicate assignedOnce(DataFlow::Node value, Expr initializer) {
  exists(Assign assignment, Name target |
    target = assignment.getATarget() and
    target.getVariable() = value.asExpr().(Name).getVariable() and
    not target.getVariable().isParameter() and
    assignment.getValue() = initializer and
    not exists(Assign other | other != assignment and
      other.getATarget().(Name).getVariable() = target.getVariable()) and
    not exists(AugAssign other | other.getTarget().(Name).getVariable() = target.getVariable())
  )
}

private predicate selfMethod(DataFlow::CallCfgNode call, Function method, string member) {
  call.getScope() = method and
  call.getFunction().asExpr().(Attribute).getName() = member and
  call.getFunction().asExpr().(Attribute).getObject().(Name).getVariable() =
    method.getArg(0).(Name).getVariable()
}

// The audit helper is trusted only at the reviewed call in AuditStream._record,
// with its unique collection assignment from the configured-secret accessor.
// No barrier is placed on the scrub(text, secrets) inside the generic helper itself.
private predicate auditReason(DataFlow::Node node) {
  exists(DataFlow::CallCfgNode call, DataFlow::CallCfgNode collection,
    Function method, Function accessor, FunctionDef helper |
    node = call and method = call.getScope() and
    call.getLocation().getFile().getRelativePath() = "src/unifi_fabric/audit.py" and
    method.getQualifiedName() = "AuditStream._record" and
    helper.getDefinedFunction().getName() = "_safe_reason" and
    helper.getScope() instanceof Module and
    helper.getLocation().getFile() = call.getLocation().getFile() and
    assignedOnce(call.getFunction(), helper.getValue()) and
    helper.getDefinedFunction().getPositionalParameterCount() = 2 and
    exists(DataFlow::CallCfgNode inner |
      inner.getScope() = helper.getDefinedFunction() and
      importedCall(inner, "unifi_fabric.secret_scrub", "scrub")
    ) and
    forall(DataFlow::CallCfgNode inner |
      inner.getScope() = helper.getDefinedFunction() and
      importedCall(inner, "unifi_fabric.secret_scrub", "scrub") |
      inner.getArg(0).asExpr().(Name).getVariable() =
        helper.getDefinedFunction().getArgByName("text").getVariable() and
      inner.getArg(1).asExpr().(Name).getVariable() =
        helper.getDefinedFunction().getArgByName("secrets").getVariable()
    ) and
    not exists(Assign assignment |
      assignment.getATarget().(Name).getVariable() =
        helper.getDefinedFunction().getArgByName("secrets").getVariable()
    ) and
    not exists(AugAssign assignment |
      assignment.getTarget().(Name).getVariable() =
        helper.getDefinedFunction().getArgByName("secrets").getVariable()
    ) and
    call.getArg(0).asExpr().(Name).getId() = "detail" and
    assignedOnce(call.getArg(1), collection.asExpr()) and
    selfMethod(collection, method, "_secrets") and
    accessor.getQualifiedName() = "AuditStream._secrets" and
    accessor.getScope() = method.getScope() and
    exists(Return ret | ret.getScope() = accessor) and
    forall(Return ret | ret.getScope() = accessor |
      exists(DataFlow::CallCfgNode configured |
        ret.getValue() = configured.asExpr() and
        importedCall(configured, "unifi_fabric.secret_scrub", "configured_secrets") and
        not exists(configured.getArgByName("include_call")) and
        configured.getArgByName("extra").asExpr().(Attribute).getName() = "secrets" and
        configured.getArgByName("extra").asExpr().(Attribute).getObject().(Name).getVariable() =
          accessor.getArg(0).(Name).getVariable()
      )
    )
  )
}

private predicate scrubbed(DataFlow::Node node) {
  exists(DataFlow::CallCfgNode call, DataFlow::CallCfgNode configured, Function method |
    node = call and method = call.getScope() and
    importedCall(call, "unifi_fabric.secret_scrub", "scrub") and
    importedCall(configured, "unifi_fabric.secret_scrub", "configured_secrets") and
    not exists(configured.getArgByName("include_call")) and
    (
      call.getLocation().getFile().getRelativePath() = "src/unifi_fabric/client.py" and
      method.getQualifiedName() = "UniFiClient._audit_write" and
      call.getArg(0).asExpr().(Name).getVariable() = method.getArgByName("upstream_error").getVariable() and
      assignedOnce(call.getArg(1), configured.asExpr()) and
      configured.getArg(0).asExpr().(Attribute).getName() = "_settings" and
      configured.getArg(0).asExpr().(Attribute).getObject().(Name).getVariable() =
        method.getArg(0).(Name).getVariable()
      or
      call.getLocation().getFile().getRelativePath() = "src/unifi_fabric/families/connector/connector.py" and
      method.getQualifiedName() = "_audit_mutation" and
      call.getArg(0).asExpr().(Name).getVariable() = method.getArgByName("path").getVariable() and
      call.getArg(1) = configured and
      exists(DataFlow::CallCfgNode route |
        configured.getArgByName("extra") = route and
        importedCall(route, "unifi_fabric.route_secrets", "request_path_secrets") and
        route.getArg(0).asExpr().(Name).getVariable() = method.getArgByName("method").getVariable() and
        route.getArg(1).asExpr().(Name).getVariable() = method.getArgByName("path").getVariable()
      )
    )
  )
  or auditReason(node)
}

private predicate masked(DataFlow::Node node) {
  exists(DataFlow::CallCfgNode call |
    importedCall(call, "unifi_fabric.redaction", "mask_error_text") and
    node = call and exists(DataFlow::Node clean | scrubbed(clean) | DataFlow::localFlow(clean, call.getArg(0)))
  )
  or
  exists(DataFlow::CallCfgNode call |
    importedCall(call, "unifi_fabric.audit_vocabulary", "mask_path") and
    call.getArgByName("relay").asExpr() instanceof True and node = call and
    exists(DataFlow::Node clean | scrubbed(clean) | DataFlow::localFlow(clean, call.getArg(0)))
  )
}

private predicate keyedMaterial(DataFlow::Node node) {
  exists(DataFlow::CallCfgNode call |
    call = API::moduleImport("hmac").getMember("digest").getACall() and
    call.getLocation().getFile().getRelativePath() = "src/unifi_fabric/fingerprint.py" and
    call.getScope().(Function).getName() = "key_digest_bytes" and
    call.getArg(0).asExpr().(Name).getId() = "_KEY" and
    node = call.getArg(1) and
    exists(Assign key, DataFlow::CallCfgNode random |
      key.getLocation().getFile() = call.getLocation().getFile() and
      key.getATarget().(Name).getId() = "_KEY" and
      random = API::moduleImport("secrets").getMember("token_bytes").getACall() and
      key.getValue() = random.asExpr() and
      random.getArg(0).asExpr().(IntegerLiteral).getValue() = 32 and
      not exists(Assign other | other != key and other.getLocation().getFile() = key.getLocation().getFile() and
        other.getATarget().(Name).getId() = "_KEY")
    )
  )
}

private predicate keyedDigest(DataFlow::Node node) {
  importedCall(node.(DataFlow::CallCfgNode), "unifi_fabric.fingerprint",
    ["key_digest_bytes", "key_digest", "key_fingerprint"])
}

class LoggingSanitizer extends CleartextLogging::Sanitizer {
  LoggingSanitizer() { scrubbed(this) or masked(this) or keyedDigest(this) }
}

class StorageSanitizer extends CleartextStorage::Sanitizer {
  StorageSanitizer() { scrubbed(this) or masked(this) or keyedDigest(this) }
}

class NormalHashSanitizer extends NormalHashFunction::Sanitizer {
  NormalHashSanitizer() { keyedMaterial(this) }
}

class ExpensiveHashSanitizer extends ComputationallyExpensiveHashFunction::Sanitizer {
  ExpensiveHashSanitizer() { keyedMaterial(this) }
}
