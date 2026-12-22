/**
 * M20 U5c: the text conversions of a definition, for the web app: a file a person imports is
 * turned into the JSON form here, in the browser, by the same code the gateway reads an engine
 * with, and an exported definition into XML by the code the gateway writes with. This entry
 * holds no engine call and nothing of Node.
 */
export { DefinitionJsonError, definitionJsonToXml } from './writes/definition-json-xml';
export { DefinitionXmlError, definitionXmlToJson } from './reads/definition-xml';
export { numbersKept, xmlNumbersKept } from './numbers';
