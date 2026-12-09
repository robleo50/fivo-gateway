/** The one channel phase B creates, uses and deletes. */
export const PROBE_CHANNEL_NAME = 'fivo-probe';

/** Fixed, made-up message text. Not HL7 and not shaped like it. */
export const PROBE_MESSAGES = [
  'FIVO-PROBE made-up test message 1 (not real data)',
  'FIVO-PROBE made-up test message 2 (not real data)',
  'FIVO-PROBE made-up test message 3 (not real data)',
] as const;

const V = '4.5.2';

const RAW_PROPERTIES = (tag: string): string => `
        <${tag} class="com.mirth.connect.plugins.datatypes.raw.RawDataTypeProperties" version="${V}">
          <batchProperties class="com.mirth.connect.plugins.datatypes.raw.RawBatchProperties" version="${V}">
            <splitType>JavaScript</splitType>
            <batchScript></batchScript>
          </batchProperties>
        </${tag}>`;

const RAW_TRANSFORMER = (tag: string): string => `
      <${tag} version="${V}">
        <elements/>
        <inboundDataType>RAW</inboundDataType>
        <outboundDataType>RAW</outboundDataType>${RAW_PROPERTIES('inboundProperties')}${RAW_PROPERTIES('outboundProperties')}
      </${tag}>`;

const RESOURCE_IDS = `<resourceIds class="linked-hash-map">
          <entry><string>Default Resource</string><string>[Default Resource]</string></entry>
        </resourceIds>`;

/**
 * Channel definition in Mirth's own export format (XML), as 4.5.2 accepts it on
 * POST /api/channels.
 *
 * - Source: JavaScript Reader that polls once a day, never on start, and returns nothing.
 * - Destination 1: JavaScript Writer that does nothing.
 * - No network connectors, no file access, no code templates, no dependencies.
 * The only id in the document is the probe channel id.
 */
export function probeChannelXml(channelId: string): string {
  return `<channel version="${V}">
  <id>${channelId}</id>
  <nextMetaDataId>2</nextMetaDataId>
  <name>${PROBE_CHANNEL_NAME}</name>
  <description>Temporary channel made by the Fivo engine probe. Holds made-up data only. Safe to delete.</description>
  <revision>1</revision>
  <sourceConnector version="${V}">
    <metaDataId>0</metaDataId>
    <name>sourceConnector</name>
    <properties class="com.mirth.connect.connectors.js.JavaScriptReceiverProperties" version="${V}">
      <pluginProperties/>
      <pollConnectorProperties version="${V}">
        <pollingType>INTERVAL</pollingType>
        <pollOnStart>false</pollOnStart>
        <pollingFrequency>86400000</pollingFrequency>
        <pollingHour>0</pollingHour>
        <pollingMinute>0</pollingMinute>
        <cronJobs/>
        <pollConnectorPropertiesAdvanced>
          <weekly>true</weekly>
          <inactiveDays>
            <boolean>false</boolean><boolean>false</boolean><boolean>false</boolean><boolean>false</boolean>
            <boolean>false</boolean><boolean>false</boolean><boolean>false</boolean><boolean>false</boolean>
          </inactiveDays>
          <dayOfMonth>1</dayOfMonth>
          <allDay>true</allDay>
          <startingHour>8</startingHour>
          <startingMinute>0</startingMinute>
          <endingHour>17</endingHour>
          <endingMinute>0</endingMinute>
        </pollConnectorPropertiesAdvanced>
      </pollConnectorProperties>
      <sourceConnectorProperties version="${V}">
        <responseVariable>None</responseVariable>
        <respondAfterProcessing>true</respondAfterProcessing>
        <processBatch>false</processBatch>
        <firstResponse>false</firstResponse>
        <processingThreads>1</processingThreads>
        ${RESOURCE_IDS}
        <queueBufferSize>1000</queueBufferSize>
      </sourceConnectorProperties>
      <script>return null;</script>
    </properties>
    <transformer version="${V}">
      <elements/>
      <inboundTemplate encoding="base64"></inboundTemplate>
      <outboundTemplate encoding="base64"></outboundTemplate>
      <inboundDataType>RAW</inboundDataType>
      <outboundDataType>RAW</outboundDataType>${RAW_PROPERTIES('inboundProperties')}${RAW_PROPERTIES('outboundProperties')}
    </transformer>
    <filter version="${V}">
      <elements/>
    </filter>
    <transportName>JavaScript Reader</transportName>
    <mode>SOURCE</mode>
    <enabled>true</enabled>
    <waitForPrevious>true</waitForPrevious>
  </sourceConnector>
  <destinationConnectors>
    <connector version="${V}">
      <metaDataId>1</metaDataId>
      <name>noop</name>
      <properties class="com.mirth.connect.connectors.js.JavaScriptDispatcherProperties" version="${V}">
        <pluginProperties/>
        <destinationConnectorProperties version="${V}">
          <queueEnabled>false</queueEnabled>
          <sendFirst>false</sendFirst>
          <retryIntervalMillis>10000</retryIntervalMillis>
          <regenerateTemplate>false</regenerateTemplate>
          <retryCount>0</retryCount>
          <rotate>false</rotate>
          <includeFilterTransformer>false</includeFilterTransformer>
          <threadCount>1</threadCount>
          <threadAssignmentVariable></threadAssignmentVariable>
          <validateResponse>false</validateResponse>
          ${RESOURCE_IDS}
          <queueBufferSize>1000</queueBufferSize>
          <reattachAttachments>true</reattachAttachments>
        </destinationConnectorProperties>
        <script>return;</script>
      </properties>${RAW_TRANSFORMER('transformer')}${RAW_TRANSFORMER('responseTransformer')}
      <filter version="${V}">
        <elements/>
      </filter>
      <transportName>JavaScript Writer</transportName>
      <mode>DESTINATION</mode>
      <enabled>true</enabled>
      <waitForPrevious>true</waitForPrevious>
    </connector>
  </destinationConnectors>
  <preprocessingScript>return message;</preprocessingScript>
  <postprocessingScript>return;</postprocessingScript>
  <deployScript>return;</deployScript>
  <undeployScript>return;</undeployScript>
  <properties version="${V}">
    <clearGlobalChannelMap>true</clearGlobalChannelMap>
    <messageStorageMode>DEVELOPMENT</messageStorageMode>
    <encryptData>false</encryptData>
    <encryptAttachments>false</encryptAttachments>
    <encryptCustomMetaData>false</encryptCustomMetaData>
    <removeContentOnCompletion>false</removeContentOnCompletion>
    <removeOnlyFilteredOnCompletion>false</removeOnlyFilteredOnCompletion>
    <removeAttachmentsOnCompletion>false</removeAttachmentsOnCompletion>
    <initialState>STARTED</initialState>
    <storeAttachments>false</storeAttachments>
    <metaDataColumns>
      <metaDataColumn><name>SOURCE</name><type>STRING</type><mappingName>mirth_source</mappingName></metaDataColumn>
      <metaDataColumn><name>TYPE</name><type>STRING</type><mappingName>mirth_type</mappingName></metaDataColumn>
    </metaDataColumns>
    <attachmentProperties version="${V}">
      <type>None</type>
      <properties/>
    </attachmentProperties>
    ${RESOURCE_IDS}
  </properties>
  <exportData>
    <metadata>
      <enabled>true</enabled>
      <pruningSettings>
        <pruneMetaDataDays>1</pruneMetaDataDays>
        <pruneContentDays>1</pruneContentDays>
        <archiveEnabled>false</archiveEnabled>
        <pruneErroredMessages>true</pruneErroredMessages>
      </pruningSettings>
    </metadata>
  </exportData>
</channel>
`;
}
