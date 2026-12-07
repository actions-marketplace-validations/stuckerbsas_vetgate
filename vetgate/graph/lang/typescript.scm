; TypeScript adds to javascript.scm (loaded together): types, decorators (NestJS), constructor injection.
(interface_declaration name: (type_identifier) @name) @def.iface
(class_declaration name: (type_identifier) @name) @def.class
(abstract_class_declaration name: (type_identifier) @name) @def.class
(extends_clause value: (identifier) @extends)
(implements_clause (type_identifier) @extends)
(extends_type_clause (type_identifier) @extends)
(method_definition name: (property_identifier) @_m parameters: (formal_parameters (required_parameter (accessibility_modifier) pattern: (identifier) @name type: (type_annotation (type_identifier) @type))) (#eq? @_m "constructor")) @inject
(public_field_definition name: (property_identifier) @name type: (type_annotation (type_identifier) @type)) @field
(required_parameter pattern: (identifier) @name type: (type_annotation (type_identifier) @type)) @typed
(decorator (call_expression function: (identifier) @method arguments: (arguments . (string (string_fragment) @path)?)) (#match? @method "^(Get|Post|Put|Patch|Delete|All|Head|Options)$")) @route.before
(decorator (call_expression function: (identifier) @_n arguments: (arguments . (string (string_fragment) @path))) (#eq? @_n "Controller")) @prefix.before
(variable_declarator name: (identifier) @name type: (type_annotation (type_identifier) @type)) @typed
(public_field_definition name: (property_identifier) @name value: [(string) (template_string) (binary_expression)] @url) @urlconst
