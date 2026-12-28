/**
 * M30 L1: the fixed built-in list of the agent data filter (safe-view.ts). A word of code or
 * free text is shown to an agent only when it is here (or is an HL7 name, see safe-view.ts).
 * Everything else is hidden. The list is what may be shown, never what to hide (Rob,
 * 2026-12-24), so a word that is also a common given name or surname is left out on purpose
 * (may, will, mark, bill, grant, rose, june, april, august, frank, jack, dean, ray, miles,
 * chase, lane, hill, page, young, long, white, brown, green, black, king, bell, wood, stone,
 * rich, case as a word stays: it is a keyword of the language).
 *
 * Lower case, one word each. Adding a word is a reviewed change: it shows that word to
 * every agent of every organization.
 */
const WORDS = `
a an the and or not no yes of to in on at by for from with without into onto over under after before between
is are was were be been being am do does did done has have had having can could should would must shall
if then else when while until unless because so that this these those it its there here where what which who
how why all any each every some none both either neither more most less least many much few other another same
such only also too very just than as but nor per via about above below again once now new old first last next
previous current true false null undefined nan none empty blank

abort accept accepted access account ack acknowledge acknowledged acknowledgement action active activity actual
adapter add added address addresses admin admission admit adt after agent alert alerts algorithm alias allow
allowed already always amount analysis analyze answer api app append application apply archive archived args
argument arguments array ascii assert assign assigned async attachment attachments attempt attempts attribute
attributes audit auth authentication authorization auto automatic available average await
back backup backups bad base basic batch begin binary bind bit block body bool boolean bound boundary branch
break bridge buffer bug build builder bulk bundle button byte bytes
cache call callback called cancel cancelled cannot capture catch category cause cdata cell cert certificate
certificates chain change changed changes channel channels char character characters charset check checked
checks child children chunk cipher class classes clean clear cleared click client clients clone close closed
cluster code codes collection column columns com combine comma command commands comment comments commit
common compare compile complete completed component components compress condition conditions config
configuration configure confirm confirmed conflict connect connected connecting connection connections
connector connectors console const constant constructor consume contain contains content contents context
continue control controller convert converted cookie copy core correct count counter counters counts create
created creates credential credentials critical cron csv current cursor custom customer
daily data database datatype datatypes date datetime day days db dead debug decimal declare decode decoded
decrypt default defaults define defined definition delay delete deleted delimited delimiter deliver delivered
delivery deny dependency deploy deployed deployment depth dequeue describe description deserialize dest
destination destinations detail details detect dev device diagnosis dicom dictionary diff digest dir direct
directory disable disabled disconnect disconnected discard dispatch dispatcher display do doc document
documents does domain done double down download drop dropped dump duplicate duration during dynamic
each edit edited edits element elements email emit empty enable enabled encode encoded encoding encounter
encrypt encrypted encryption end endpoint ends engine engines enqueue ensure enter entity entries entry enum
env environment eof equal equals err error errored errors escape eval evaluate event events every exact
example exceeded except exception exceptions exchange exclude exec execute executed execution exist exists
exit expected expire expired expires export expression ext extend extension extensions external extract
facility fail failed failing fails failure failures fallback false fatal feature feed fetch fhir field fields
file filename files fill filter filtered filters final finally find finish finished first fix fixed flag flags
float flow flush folder follow following for force forbidden foreach form format formats formatted formatter
forward found frame frames free frequency from ftp full function functions
gateway gateways general generate generated generator get gets global globals go good group groups guard guid
gzip
halt halted handle handled handler handlers handshake has hash hashmap have header headers health heartbeat
height help helper hex hidden hide high history hl7 hold home hook host hostname hosts hour hours href html http
https
id identifier identifiers identity ids idle if ignore ignored image immediate implement import imported in
inbound include included includes incoming incomplete index indexes info information init initial initialize
inline inner input inputs insert inserted inside install installed instance instanceof instances int integer
integration interface interfaces internal interval into invalid invoke io ip is iso issue issued issuer item
items iterate iterator
java javascript jdbc jms job jobs join joined js json jsp jwt
keep keepalive key keys keystore kind known
lab label labels laboratory language large last latency later latest layer layout ldap leading left legacy
length less let level levels library license lifetime like limit limits line lines link linked links list
listen listener listening lists literal lis llp load loaded loader local locale localhost location lock locked
log logged logger logging logic login logout logs lookup loop low lower
made mail main make manager manual map mapped mapper mapping mappings maps mask masked match matched matches max
maximum mean media memory merge merged message messages meta metadata method methods metric metrics middle
millis milliseconds mime min minimum minute minutes mirth missing mllp mode model modified modify module
monitor month months more move moved ms msg msh multi multipart multiple must
nack name named names namespace native nested net network never new newline next no node nodes none normal
normalize not note notes nothing notice notification notify now ns null number numbers numeric
oie object objects observation observations obx occur occurred of off offset oid ok old on once one online only
open opened operation operations operator option optional options or oracle order ordered orders org origin
original other out outbound outcome outgoing output outputs outside over overflow override overwrite owner
pack package packet pad padding pair param parameter parameters params parent parse parsed parser parsing part
partial parts pass passed password path paths pattern patient patients pause paused payload pdf peer pending
percent performance period permission permissions persist persistent phase ping pipe pipeline pkcs place plain
plan platform plugin plugins point pointer policy poll polling pool pop port ports position post postgres
postgresql postprocessor prefix prepare prepared preprocessor present preserve prev previous primary print
priority private problem procedure process processed processing processor produce product production profile
program progress prop properties property protocol provider proxy prune pruned pruner pruning public publish
pull purge push put
queries query queue queued queues quiet quote quoted
range rate raw re reach read reader reading reads ready real reason reasons receive received receiver
receiving recent reconnect record records recover recovery redeploy redirect reference refresh refused regex
region register registered registry reject rejected relative release reload remote remove removed rename
render repeat repeating replace replaced replay reply report request requests require required reset resolve
resolved resource resources response responses rest restart restarted restore restored result results resume
retries retry return returned returns reuse reverse revert revision revisions rhino right role roles rollback
root rotate round route routed router routes routing row rows rule rules run runner running runs runtime
safe same sample save saved scan schedule scheduled scheduler schema scope script scripts search second
seconds secret section secure security seed segment segments select selected selector self send sender sending
sends sent separator sequence serial serialize serialized serializer server servers service services session
sessions set sets setting settings setup sftp sha shared shell short should show shown shutdown side sign
signal signature signed silent simple since single site size skip skipped sleep slot slow small smb smtp soap
socket soft sort sorted source sources space spec special specific split sql ssl stack stage standard start
started starting starts startup state statement states static statistics stats status step steps stop stopped
stopping storage store stored stream strict string strings strip struct structure style sub subject submit
subscribe substring success successful successfully suffix sum summary support supported suspend switch sync
synchronize syntax sys system
tab table tables tag tags take target targets task tasks tcp temp template templates temporary tenant terminate
test tested testing tests text than then thread threads threshold throttle through throw thrown time timed
timeout timer times timestamp title tls tmp to today token tokens tool tools top topic total trace track
traffic trailing transaction transactions transfer transform transformed transformer transformers translate
transmit transport tree trigger trim true truncate truncated trust truststore try tune tuple type typeof types
udp ui uid unable unauthorized undefined undeploy undeployed unexpected unicode unique unit unknown unlock
unsupported until up update updated updates upgrade upload upper uri url urls usage use used user username
users uses using utc utf util utils uuid
valid validate validated validation validator value values var variable variables vendor verbose verify
version versions via view virtual visible visit void volume
wait waiting warn warning warnings was watch web webservice week weeks when where while whitespace whole width
window with within without word work worker wrap write writer writes writing written wrong
x12 xml xmlns xpath xsd xsl xslt xstream
year years yes yet zero zip zone

accession allergy appointment assigning authority birth city claim clinic clinical code coded country
coverage department discharge dob doctor dose drug ehr emr encounter ethnicity family finding gender given
guarantor hospital immunization insurance insured maiden marital medical medication mrn mpi nurse observation
organization payer pharmacy phone physician plan practitioner prescription procedure provider race referral
referring relationship religion result room sex specimen ssn state street surname transfer unit ward
adt oru orm orl oml omp rde rds ras siu mdm dft bar mfn qry qbp rsp vxu ack nack hl7v2 ccd cda ihe pix pdq xds
bundle composition condition diagnostic identifier medication observation patient practitioner reference
resource telecom use system display coding codeable concept quantity period
`;

export const SAFE_WORDS: ReadonlySet<string> = new Set(WORDS.split(/\s+/).filter(Boolean));

/**
 * HL7 v2 segment names shown as they are (and with a field path: PID.5.1, PID-3). A segment
 * that starts with Z is the site's own; it is shown only with a field path or as a whole
 * literal of code (safe-view.ts), because three capitals alone may be a name.
 */
export const HL7_SEGMENTS: ReadonlySet<string> = new Set(
  (
    'MSH MSA ERR EVN PID PD1 PV1 PV2 NK1 AL1 DG1 PR1 GT1 IN1 IN2 IN3 OBR OBX ORC NTE RXA RXE RXO RXR RXD RXG ' +
    'RXC SCH AIS AIG AIL AIP TXA FT1 MRG ROL SPM SAC TQ1 TQ2 QRD QRF QPD RCP DSC DSP BHS BTS FHS FTS ZZZ ' +
    'ACC IAM DRG PDA UB1 UB2 CTD CTI BLG FAC PRD RF1 AUT MFI MFE STF PRA ORG SFT UAC NDS NCK'
  ).split(' '),
);

/** HL7 v2 message type names (with a trigger event: ADT^A01, ADT_A01). */
export const HL7_MESSAGE_TYPES: ReadonlySet<string> = new Set(
  'ACK ADT BAR DFT MDM MFN OML OMP ORL ORM ORU QBP QRY RAS RDE RDS RSP SIU VXU'.split(' '),
);

const set = (text: string): ReadonlySet<string> => new Set(text.split(/\s+/).filter(Boolean));

/** M38 C0b: the elements of HTML, shown as tag names in a template. */
export const HTML_TAGS: ReadonlySet<string> = set(`
html head title meta link style script body div span p br hr h1 h2 h3 h4 h5 h6 table caption colgroup col thead
tbody tfoot tr th td ul ol li dl dt dd a img b i u s em strong small big sub sup center font pre code blockquote
header footer section article nav main aside form input label button select option textarea fieldset legend
`);

/** M38 C0b: the attributes of HTML, shown as names; their values have their own rule. */
export const HTML_ATTRIBUTES: ReadonlySet<string> = set(`
id class style src href alt title width height border cellpadding cellspacing align valign bgcolor color colspan
rowspan size face type name value lang dir charset content http-equiv rel media target nowrap xmlns method action
`);

/** M38 C0b: the words of CSS: parts of property names, values and the common fonts. */
export const CSS_WORDS: ReadonlySet<string> = set(`
font family size weight style variant line height letter word spacing text align decoration transform indent
vertical white space color background image repeat attachment position border top right bottom left width radius
collapse margin padding display float clear overflow visibility opacity min max box sizing shadow list type
content page break before after inside avoid always table layout cell row empty side caption
bold bolder lighter normal italic oblique underline overline none inherit initial auto solid dashed dotted double
inline block flex grid relative absolute fixed static hidden visible scroll center justify middle baseline super
sub uppercase lowercase capitalize nowrap wrap transparent important media print screen all root first last child
hover even odd nth
black white red green blue gray grey silver navy maroon yellow orange purple teal lightgray lightgrey darkgray
rgb rgba serif sans monospace arial helvetica verdana georgia tahoma calibri times new roman courier
`);
