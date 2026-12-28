import { registerYamlParser } from './parse/detect';
import { parseYaml } from './parse/yaml';

// Mirrors what the workers of both apps do at startup.
registerYamlParser(parseYaml);
