; Shared ECMAScript queries (javascript + typescript grammars).
(import_statement source: (string (string_fragment) @spec)) @import
(import_statement (import_clause (identifier) @local) source: (string (string_fragment) @spec)) @import
(import_statement (import_clause (namespace_import (identifier) @local)) source: (string (string_fragment) @spec)) @import
(import_statement (import_clause (named_imports (import_specifier name: (_) @imported alias: (_)? @local))) source: (string (string_fragment) @spec)) @import
(variable_declarator name: (identifier) @local value: (call_expression function: (identifier) @_r arguments: (arguments . (string (string_fragment) @spec))) (#eq? @_r "require")) @import
(variable_declarator name: (object_pattern (shorthand_property_identifier_pattern) @imported) value: (call_expression function: (identifier) @_r arguments: (arguments . (string (string_fragment) @spec))) (#eq? @_r "require")) @import
(function_declaration name: (identifier) @name parameters: (formal_parameters) @params) @def.fn
(generator_function_declaration name: (identifier) @name parameters: (formal_parameters) @params) @def.fn
(method_definition name: (_) @name parameters: (formal_parameters) @params) @def.method
(variable_declarator name: (identifier) @name value: (arrow_function parameters: (formal_parameters) @params)) @def.fn
(variable_declarator name: (identifier) @name value: (function_expression parameters: (formal_parameters) @params)) @def.fn
(call_expression function: (identifier) @name) @call
(call_expression function: (member_expression object: (_) @recv property: (property_identifier) @name)) @call
(new_expression constructor: (identifier) @name) @call
(call_expression function: (member_expression object: (identifier) @_o property: (property_identifier) @method) arguments: (arguments . (string (string_fragment) @path) (_)* . [(identifier) @handler (member_expression property: (property_identifier) @handler) (call_expression function: (identifier) @handler) (call_expression function: (member_expression property: (property_identifier) @handler)) (arrow_function) (function_expression)] .) (#match? @_o "^(app|router|server|api|routes?|\\w*[Rr]outer|\\w*App)$") (#match? @method "^(get|post|put|patch|delete|all)$")) @route
(call_expression function: (identifier) @_f arguments: (arguments . (string (string_fragment) @name) . [(arrow_function) (function_expression)]) (#match? @_f "^(it|test)$")) @test
(variable_declarator name: (identifier) @name value: (new_expression constructor: (identifier) @type)) @typed
(export_statement "*" source: (string (string_fragment) @spec)) @reexport
(export_statement (export_clause (export_specifier name: (_) @imported alias: (_)? @local)) source: (string (string_fragment) @spec)) @reexport
(export_statement "default" declaration: (_ name: (_) @name)) @exportdefault
(export_statement "default" value: (identifier) @name) @exportdefault
(export_statement (export_clause (export_specifier name: (_) @name alias: (identifier) @_a)) !source (#eq? @_a "default")) @exportdefault
; --- cross layer: HTTP client calls, raw SQL text, ORM access / mapping (contract: ../adapters.py)
(call_expression function: (identifier) @name arguments: (arguments . (_) @url) (#match? @name "^(fetch|axios|ky|got|request|superagent)$")) @http
(call_expression function: (member_expression object: _ @recv property: (property_identifier) @name) arguments: (arguments . (_) @url) (#match? @name "^(get|post|put|patch|delete|head|request|options|fetch|ajax)$") (#match? @recv "(?i)(http|axios|client|ky|got|superagent|request|fetch|api|[$])")) @http
(call_expression function: [(identifier) @name (member_expression property: (property_identifier) @name) (await_expression (identifier) @name)] arguments: (arguments . [(string) (template_string)] @url (#match? @url "^([`'\"]((https?:)?//|/[a-zA-Z0-9_{$:.-])|`[$][{][^}]*[}]/)"))) @httpcand
(call_expression function: [(identifier) @name (member_expression property: (property_identifier) @name) (await_expression (identifier) @name)] arguments: (arguments . (identifier) @url)) @httpfwd
[(string) (template_string)] @sql (#match? @sql "(?i)(select|insert|update|delete|merge|truncate|create)[^a-z]")
(variable_declarator name: (identifier) @name value: [(string) (template_string) (binary_expression)] @url) @urlconst
(call_expression function: (member_expression object: (member_expression object: _ @recv property: (property_identifier) @name) property: (property_identifier) @_v) (#match? @_v "^(findMany|findFirst|findFirstOrThrow|findUnique|findUniqueOrThrow|create|createMany|createManyAndReturn|update|updateMany|upsert|delete|deleteMany|count|aggregate|groupBy)$")) @dbuse
(call_expression function: (member_expression object: (identifier) @name property: (property_identifier) @_v) (#match? @_v "^(findAll|findOne|findByPk|findOrCreate|findAndCountAll|create|bulkCreate|update|upsert|destroy|count|max|min|sum|increment|decrement|restore|truncate)$") (#match? @name "^[A-Z]")) @dbuse
(call_expression function: (member_expression object: (identifier) @name property: (property_identifier) @_i) arguments: (arguments (_) (object (pair key: (property_identifier) @_k value: (string (string_fragment) @table)))) (#eq? @_i "init") (#eq? @_k "tableName")) @model
(variable_declarator name: (identifier) @name value: (call_expression function: (member_expression property: (property_identifier) @_d) arguments: (arguments . (string (string_fragment) @ent)))  (#eq? @_d "define")) @model
(call_expression function: (await_expression (identifier) @name)) @call
(export_statement (export_clause (export_specifier name: (identifier) @ent alias: (identifier) @name)) !source) @modelalias

; --- cross layer, URL-less APIs: RPC routers (tRPC style) and GraphQL (contract: ../adapters.py @rpc*, @gql*)
(call_expression function: [(identifier) (member_expression property: (property_identifier))] @_rf (#match? @_rf "[Rr]outer") arguments: (arguments (object (pair key: [(property_identifier) (string (string_fragment))] @path value: (call_expression function: (member_expression property: (property_identifier) @method) arguments: (arguments (identifier)? @handler) (#match? @method "^(query|mutation|subscription)$"))) @route)))
(call_expression function: [(identifier) (member_expression property: (property_identifier))] @_rf (#match? @_rf "[Rr]outer") arguments: (arguments (object (pair key: [(property_identifier) (string (string_fragment))] @name value: (identifier) @child)))) @rpcmount
(call_expression function: (member_expression object: (member_expression) @recv property: (property_identifier) @name) (#match? @name "^(useQuery|useMutation|useInfiniteQuery|useSuspenseQuery|useSuspenseInfiniteQuery|useSubscription|invalidate|fetch|prefetch|ensureData|setData|getData|query|mutate)$")) @rpccall
(variable_declarator name: (identifier) @name value: (call_expression function: (identifier) @_g arguments: (template_string) @gql) (#match? @_g "^(gql|graphql)$")) @gqlconst
(call_expression function: (identifier) @_g arguments: (template_string) @gql (#match? @_g "^(gql|graphql)$")) @gqlop
(call_expression function: [(identifier) (member_expression property: (property_identifier))] @_f arguments: (arguments . (identifier) @doc) (#match? @_f "(?i)(query|mutat|subscri)")) @gqluse
(call_expression function: (member_expression property: (property_identifier) @_f) arguments: (arguments (object (pair key: (property_identifier) @_k value: (identifier) @doc))) (#match? @_f "(?i)(query|mutate|subscribe)") (#match? @_k "^(query|mutation)$")) @gqluse
(pair key: (property_identifier) @method (#match? @method "^(Query|Mutation|Subscription)$") value: (object [(pair key: (property_identifier) @path value: [(arrow_function) (function_expression) (identifier) @handler]) (method_definition name: (property_identifier) @path)] @route))
(variable_declarator name: (object_pattern (shorthand_property_identifier_pattern) @imported) value: (await_expression (call_expression function: (import) arguments: (arguments . (string (string_fragment) @spec))))) @import
