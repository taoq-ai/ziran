# Parser choices

The renderer already protects code samples. Keep heading detection there instead
of searching raw Markdown. Shell tokenization removes quotes, so filtering on a
literal executable name before tokenization can skip commands. YAML block lines
can be parts of one command. Require a language label to select YAML parsing.
