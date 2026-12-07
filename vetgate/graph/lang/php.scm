; PHP adapter: the whole language is this file (plus one registry row).
(namespace_use_clause [(qualified_name) (name)] @spec) @import
(class_declaration name: (name) @name) @def.class
(interface_declaration name: (name) @name) @def.iface
(trait_declaration name: (name) @name) @def.class
(function_definition name: (name) @name parameters: (formal_parameters) @params) @def.fn
(method_declaration name: (name) @name parameters: (formal_parameters) @params) @def.method
(base_clause [(name) @extends (qualified_name (name) @extends)])
(class_interface_clause [(name) @extends (qualified_name (name) @extends)])
(function_call_expression function: (name) @name) @call
(member_call_expression object: (_) @recv name: (name) @name) @call
(scoped_call_expression scope: (_) @recv name: (name) @name) @call
(object_creation_expression (name) @name) @call
(property_declaration (named_type) @type (property_element (variable_name (name) @name))) @field
(method_declaration name: (name) @_m parameters: (formal_parameters (property_promotion_parameter (named_type) @type (variable_name (name) @name))) (#eq? @_m "__construct")) @inject
(simple_parameter (named_type) @type (variable_name (name) @name)) @typed
(scoped_call_expression scope: (name) @_s name: (name) @method arguments: (arguments . (argument (string (string_content) @path)) . (argument (array_creation_expression (array_element_initializer (class_constant_access_expression . (name) @handlercls)) . (array_element_initializer (string (string_content) @handler))))) (#eq? @_s "Route")) @route
