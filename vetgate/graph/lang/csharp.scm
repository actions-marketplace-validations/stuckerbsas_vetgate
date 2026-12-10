; C# adapter: definitions, calls, imports, routes. Capture names are the language-neutral contract (see ../adapters.py).
(using_directive [(qualified_name) (identifier)] @spec) @import
(class_declaration name: (identifier) @name parameters: (parameter_list)? @params) @def.class
(record_declaration name: (identifier) @name parameters: (parameter_list)? @params) @def.class
(struct_declaration name: (identifier) @name) @def.class
(interface_declaration name: (identifier) @name) @def.iface
(method_declaration name: (identifier) @name parameters: (parameter_list) @params) @def.method
(constructor_declaration name: (identifier) @name parameters: (parameter_list) @params) @def.ctor
(local_function_statement name: (identifier) @name parameters: (parameter_list) @params) @def.fn
(base_list [(identifier) @extends (generic_name (identifier) @extends) (qualified_name name: (identifier) @extends)])
(invocation_expression function: (identifier) @name) @call
(invocation_expression function: (generic_name (identifier) @name)) @call
(invocation_expression function: (member_access_expression expression: _ @recv name: (identifier) @name)) @call
(invocation_expression function: (member_access_expression expression: _ @recv name: (generic_name (identifier) @name))) @call
(object_creation_expression type: (identifier) @name) @call
(field_declaration (variable_declaration type: (_) @type (variable_declarator . (identifier) @name))) @field
(property_declaration type: (_) @type name: (identifier) @name) @field
(constructor_declaration parameters: (parameter_list (parameter type: (_) @type name: (identifier) @name))) @inject
(class_declaration (parameter_list (parameter type: (_) @type name: (identifier) @name))) @inject
(parameter type: (_) @type name: (identifier) @name) @typed
(attribute name: (identifier) @method (attribute_argument_list . (attribute_argument (string_literal (string_literal_content) @path))) (#match? @method "^Http(Get|Post|Put|Delete|Patch|Head|Options)")) @route
(attribute name: (identifier) @method (#match? @method "^Http(Get|Post|Put|Delete|Patch|Head|Options)$") .) @route
(attribute name: (identifier) @_n (attribute_argument_list . (attribute_argument (string_literal (string_literal_content) @path))) (#eq? @_n "Route")) @prefix
(invocation_expression function: (member_access_expression expression: _ @recv name: (identifier) @method) arguments: (argument_list . (argument [(string_literal (string_literal_content) @path) (verbatim_string_literal) @path]) . (argument [(identifier) @handler (member_access_expression name: (identifier) @handler) (cast_expression value: [(identifier) @handler (member_access_expression name: (identifier) @handler)])])) (#match? @method "^Map(Get|Post|Put|Delete|Patch)$")) @route
(invocation_expression function: (member_access_expression expression: _ @recv name: (identifier) @method) arguments: (argument_list . (argument [(string_literal (string_literal_content) @path) (verbatim_string_literal) @path]) . (argument [(lambda_expression) (anonymous_method_expression)])) (#match? @method "^Map(Get|Post|Put|Delete|Patch)$")) @route
; MapMethods("/p", ["PATCH"] | new[] { "PUT" }, handler): the verb is read from the second argument
(invocation_expression function: (member_access_expression expression: _ @recv name: (identifier) @_mm) arguments: (argument_list . (argument [(string_literal (string_literal_content) @path) (verbatim_string_literal) @path]) . (argument (_) @method) . (argument [(identifier) @handler (member_access_expression name: (identifier) @handler) (cast_expression value: [(identifier) @handler (member_access_expression name: (identifier) @handler)]) (lambda_expression) (anonymous_method_expression)])) (#eq? @_mm "MapMethods")) @route
; endpoints with a path but no handler method: health checks, SignalR hubs (the hub class is the handler), MCP servers
(invocation_expression function: (member_access_expression expression: _ @recv name: [(identifier) @_mx (generic_name (identifier) @_mx (type_argument_list . (identifier) @handler))]) arguments: (argument_list . (argument (string_literal (string_literal_content) @path))) (#match? @_mx "^Map(HealthChecks|Hub|Mcp|BlazorHub)$") (#match? @path "^/")) @route
(method_declaration (attribute_list (attribute name: (identifier) @_a)) name: (identifier) @name (#match? @_a "^(Fact|Theory|Test|TestMethod|TestCase)$")) @test
(variable_declarator . (identifier) @name (invocation_expression function: (member_access_expression expression: _ @recv name: (identifier) @_m) arguments: (argument_list . (argument (string_literal (string_literal_content) @path)))) (#eq? @_m "MapGroup")) @group
(variable_declarator . (identifier) @name (invocation_expression function: (member_access_expression expression: (invocation_expression function: (member_access_expression expression: _ @recv name: (identifier) @_m) arguments: (argument_list . (argument (string_literal (string_literal_content) @path)))))) (#eq? @_m "MapGroup")) @group
; --- dependency injection registrations (vetgate/graph/di.py reads the shape of the call)
(invocation_expression function: (member_access_expression name: [(identifier) @_d (generic_name (identifier) @_d)]) (#match? @_d "^(TryAdd|Add)(Keyed)?(Scoped|Singleton|Transient)$|^Add(HostedService|DbContext|DbContextFactory|DbContextPool|PooledDbContextFactory|HttpClient)$")) @di
(variable_declarator . (identifier) @name (object_creation_expression type: (identifier) @type)) @typed
(variable_declarator . (identifier) @name (object_creation_expression type: (generic_name) @type)) @typed
(variable_declarator . (identifier) @name (invocation_expression function: (member_access_expression expression: (identifier) @_s name: (generic_name (identifier) @_f (type_argument_list . (_) @type)))) (#match? @_s "^(Substitute|Mock)$") (#match? @_f "^(For|ForPartsOf|Of)$")) @typed
(method_declaration returns: (_) @type name: (identifier) @name) @rettype
(local_function_statement type: (_) @type name: (identifier) @name) @rettype
(variable_declarator . (identifier) @name [(invocation_expression function: (identifier) @call) (await_expression (invocation_expression function: (identifier) @call))]) @typedcall
(variable_declarator . (tuple_pattern) @names [(invocation_expression function: (identifier) @call) (await_expression (invocation_expression function: (identifier) @call))]) @typedcall
; --- test doubles: the lambda parameter of m.Setup(x => x.F()) is m; m.Object.F() and m.Received().F() call F on m
(invocation_expression function: (member_access_expression expression: _ @recv name: [(identifier) @_m (generic_name (identifier) @_m)]) arguments: (argument_list . (argument (lambda_expression parameters: (implicit_parameter) @name))) (#match? @_m "^(Setup|SetupSequence|SetupGet|SetupSet|Verify|VerifyGet|VerifySet)$")) @recvalias
(invocation_expression function: (member_access_expression expression: _ @recv name: [(identifier) @_m (generic_name (identifier) @_m)]) arguments: (argument_list . (argument (lambda_expression parameters: (parameter_list . (parameter name: (identifier) @name) .)))) (#match? @_m "^(Setup|SetupSequence|SetupGet|SetupSet|Verify|VerifyGet|VerifySet)$")) @recvalias
(invocation_expression function: (member_access_expression expression: (member_access_expression expression: _ @recv name: (identifier) @_o) name: [(identifier) @name (generic_name (identifier) @name)]) (#eq? @_o "Object")) @callpref
(invocation_expression function: (member_access_expression expression: (invocation_expression function: (member_access_expression expression: _ @recv name: (identifier) @_r)) name: [(identifier) @name (generic_name (identifier) @name)]) (#match? @_r "^(Received|DidNotReceive|ReceivedWithAnyArgs|DidNotReceiveWithAnyArgs)$")) @callpref
(variable_declaration type: (_) @type (variable_declarator . (identifier) @name) (#not-match? @type "^(var|dynamic)$")) @typed
(foreach_statement type: (_) @type left: (identifier) @name (#not-match? @type "^(var|dynamic)$")) @typed
(catch_declaration type: (_) @type name: (identifier) @name) @typed
; --- cross layer: HTTP client calls, raw SQL text, EF access / mapping / migrations (contract: ../adapters.py)
(invocation_expression function: (member_access_expression name: [(identifier) @name (generic_name (identifier) @name)]) arguments: (argument_list . (argument [(string_literal) (interpolated_string_expression) (verbatim_string_literal)] @url)) (#match? @name "^(Get|Post|Put|Patch|Delete|Head)(Async|FromJsonAsync|AsJsonAsync|StringAsync|StreamAsync|ByteArrayAsync)$")) @http
[(string_literal) (verbatim_string_literal) (raw_string_literal) (interpolated_string_expression)] @sql (#match? @sql "(?i)(select|insert|update|delete|merge|truncate|create)[^a-z]")
(invocation_expression function: (member_access_expression expression: (member_access_expression expression: _ @recv name: (identifier) @name) name: (identifier)) (#match? @recv "^(this[.])?_?[a-z][a-zA-Z0-9_]*$") (#match? @name "^[A-Z]")) @dbuse
(invocation_expression function: (member_access_expression expression: (invocation_expression function: (member_access_expression expression: _ @recv name: (generic_name (identifier) @_s (type_argument_list (identifier) @name)))) name: (identifier)) (#eq? @_s "Set")) @dbuse
(from_clause (member_access_expression expression: _ @recv name: (identifier) @name) (#match? @recv "^(this[.])?_?[a-z][a-zA-Z0-9_]*$")) @dbuse
(property_declaration type: (generic_name (identifier) @_t (type_argument_list . (identifier) @ent .)) name: (identifier) @name (#eq? @_t "DbSet")) @model
(class_declaration (attribute_list (attribute name: (identifier) @_a (attribute_argument_list . (attribute_argument (string_literal (string_literal_content) @table))))) name: (identifier) @name (#eq? @_a "Table")) @model
(invocation_expression function: (member_access_expression expression: (invocation_expression function: (member_access_expression name: (generic_name (identifier) @_e (type_argument_list (identifier) @name)))) name: (identifier) @_m) arguments: (argument_list . (argument (string_literal (string_literal_content) @table))) (#eq? @_e "Entity") (#eq? @_m "ToTable")) @model
(invocation_expression function: (member_access_expression name: (generic_name (identifier) @_e (type_argument_list (identifier) @name))) (#eq? @_e "Entity")) @modelctx
(method_declaration parameters: (parameter_list (parameter type: (generic_name (identifier) @_g (type_argument_list (identifier) @name)) (#eq? @_g "EntityTypeBuilder")))) @modelctx
(invocation_expression function: (member_access_expression name: (identifier) @_m) arguments: (argument_list . (argument (string_literal (string_literal_content) @table))) (#eq? @_m "ToTable")) @totable
(invocation_expression function: (member_access_expression name: (identifier) @_m) arguments: (argument_list (argument (identifier) @_n (string_literal (string_literal_content) @table))) (#eq? @_m "CreateTable") (#eq? @_n "name")) @tabledef
(field_declaration (variable_declaration (variable_declarator . (identifier) @name (_) @url))) @urlconst
(property_declaration name: (identifier) @name value: (_) @url) @urlconst
(invocation_expression function: (member_access_expression expression: (_) @recv name: (identifier) @name) arguments: (argument_list . (argument [(string_literal) (interpolated_string_expression) (verbatim_string_literal)] @url)) (#eq? @name "Append") (#match? @recv "^_?[uU]rl(Builder|Bld)?_?$")) @http
(object_creation_expression arguments: (argument_list . (argument (string_literal (string_literal_content) @name))) initializer: (initializer_expression (assignment_expression right: (member_access_expression name: (identifier) @_sp))) (#eq? @_sp "StoredProcedure")) @sproc
(invocation_expression arguments: (argument_list . (argument (string_literal (string_literal_content) @name)) (argument (member_access_expression name: (identifier) @_sp)) (#eq? @_sp "StoredProcedure"))) @sproc
