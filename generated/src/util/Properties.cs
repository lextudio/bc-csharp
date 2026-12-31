namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;
using Asn1UtcTime = Org.BouncyCastle.Asn1.Asn1UtcTime;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// Utility method for accessing properties values - properties can be set in java.security,
/// thread local, and system properties. They are checked for in the same order with
/// checking stopped as soon as a value is found.
/// </summary>
public partial class Properties {
	/// <summary>If set the provider will attempt, where possible, to behave the same way as the oracle one.</summary>
	public const string EmulateOracle = "org.bouncycastle.emulate.oracle";

	/// <summary>
	/// A PKCS12 file which does not require a password will normally throw an exception if a password
	/// is provided. Setting PKCS12_IGNORE_USELESS_PASSWD to "true" will result in the provider ignoring a
	/// password if one is provided and not required.
	/// </summary>
	public const string Pkcs12IgnoreUselessPasswd = "org.bouncycastle.pkcs12.ignore_useless_passwd";

	/// <summary>If set, a PKCS12 file with a larger iteration count on PBE processing will rejected.</summary>
	public const string Pkcs12MaxItCount = "org.bouncycastle.pkcs12.max_it_count";

	/// <summary>
	/// The PBE iteration count the PKCS12 keystore uses when writing a file - the write-side
	/// counterpart of <see cref="Properties.Pkcs12MaxItCount"/>, which only bounds what is accepted on load.
	/// Default 300,000 for the key and certificate encryption, twice that for the integrity MAC.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Note that Windows currently reports an error importing a PKCS#12 file whose key and
	/// certificate encryption uses a PBE iteration count of 600,000 or greater (it accepts 600,000
	/// for the MAC), so setting this property to 600,000 or more produces files Windows may refuse.
	/// </para><para>
	/// Lowering this trades password-cracking resistance for store/load time, and is only worth
	/// doing where something other than the passphrase carries the confidentiality of the file -
	/// a machine-generated high-entropy password, or a keystore held somewhere already protected.
	/// It is deliberately an operator decision rather than a per-call one: a deployment that wants
	/// cheaper files sets it once at startup for the whole JVM.
	/// </para><para>
	/// A value outside 1 .. 2,500,000 is ignored and the default used, so a mistyped property fails
	/// towards the default rather than towards a file with no PBE work in it; the upper bound keeps
	/// the doubled MAC count inside the 5,000,000 that <see cref="Properties.Pkcs12MaxItCount"/> defaults to, so
	/// a file written under this property can always be read back. Read via
	/// <see cref="Properties.AsInteger"/>.</para>
	/// </remarks>
	public const string Pkcs12StoreItCount = "org.bouncycastle.pkcs12.store_it_count";

	/// <summary>
	/// The PBKDF2 iteration count the PKCS12 keystore uses for an RFC 9579 PBMAC1 integrity MAC when
	/// writing a file. Default 65,536.
	/// </summary>
	/// <remarks>
	/// <para>
	/// This is the count that sets the work factor of a PBMAC1 MAC - the MacData count beside it is
	/// unused ballast under RFC 9579 sec. 6 - and it is also the floor for a count taken from a file
	/// that has been loaded: a file keeps its own count where that is at least this, and is raised to
	/// it otherwise, since the file being re-stored is no longer the one its count was chosen for.
	/// Reading is unaffected: a file's MAC can only be verified with the count it was made with.
	/// </para><para>
	/// A value outside 1 .. 2,500,000 is ignored and the default used, so a mistyped property fails
	/// towards the default rather than towards a file with no work in its MAC. Read via
	/// <see cref="Properties.AsInteger"/>.</para>
	/// </remarks>
	public const string Pkcs12Pbkdf2ItCount = "org.bouncycastle.pkcs12.pbkdf2_it_count";

	/// <summary>
	/// Maximum time, in seconds, that a downloaded CRL is cached by the internal CrlCache used
	/// by the CertPath validator and X509RevocationChecker. When set to a positive value, cached
	/// entries are evicted whichever expires sooner: the configured TTL or the CRL's own
	/// <c>nextUpdate</c>. Default (or 0) preserves the legacy behaviour of evicting only when
	/// <c>nextUpdate</c> has passed.
	/// </summary>
	public const string X509CrlCacheTtl = "org.bouncycastle.x509.crl_cache_ttl";

	/// <summary>
	/// If set to "true", the BC CertPath validator, X509RevocationChecker and both PKIXCertPathReviewer
	/// classes (and so SignedMailValidator, which uses the pkix one by default) will attempt to
	/// download CRLs over the network using URIs from each certificate's CRL Distribution Points
	/// extension when no PKIXCRLStore on the supplied PKIXParameters can satisfy the lookup.
	/// Default (unset / "false") preserves the legacy behaviour of relying entirely on caller-supplied
	/// CertStore / PKIXCRLStore registrations — "No CRLs found for issuer ..." is the result
	/// when the caller hasn't registered a store and this property is off.
	/// </summary>
	public const string X509EnableCrldp = "org.bouncycastle.x509.enableCRLDP";

	/// <summary>
	/// Optional comma separated list of the protocols a CRL Distribution Point may name, applied
	/// by the internal CrlCache used by the CertPath validator and X509RevocationChecker before
	/// any connection is opened. Protocol names are matched without regard to case, so
	/// "http,https,ldap" refuses a distribution point naming ftp, file, jar or anything else the
	/// JVM happens to have a URL handler for. Default (unset or empty) leaves the protocol
	/// unrestricted: RFC 5280 sec. 4.2.1.13 requires a distribution point URI to name a protocol
	/// but does not limit which, and BC supports http, https, ftp and ldap here, so this is an
	/// operator policy for deployments that want a narrower set rather than a default.
	/// </summary>
	/// <remarks>
	/// Note the CRL fetch this governs only happens at all when <see cref="Properties.X509EnableCrldp"/> is set.
	/// </remarks>
	public const string X509CrldpProtocols = "org.bouncycastle.x509.CRLDP_protocols";

	/// <summary>
	/// The most iPAddress ranges the permitted name constraints of a certification path may come to hold
	/// (default 4096). Each name-constrained certificate intersects its own permitted ranges with those
	/// already accumulated, so a chain of CA certificates can otherwise multiply the set at every level;
	/// exceeding the limit fails path validation. A value that is not a positive integer is ignored and the
	/// default used, so a mistyped value cannot turn the limit off.
	/// </summary>
	public const string X509MaxNameConstraintIpRanges = "org.bouncycastle.x509.max_name_constraint_ip_ranges";

	/// <summary>
	/// The largest OCSP response, in bytes, the CertPath validator - or the JSSE server's OCSP
	/// stapling fetch - will read from a responder.
	/// A responder's Content-Length can narrow this but never widen it, so a responder declaring
	/// (and sending) hundreds of megabytes is cut off rather than read into the heap. Default is
	/// 64K, which is far above any real response; a value that is not a positive integer is
	/// ignored and the default used, so a mistyped value cannot turn the limit off. Exceeding the limit fails the
	/// OCSP check the same way an unreachable responder does, so a caller with CRLs configured
	/// falls back to those.
	/// </summary>
	public static readonly string OcspMaxResponseSize = "Org.BouncyCastle.Ocsp.MaxResponseSize";

	/// <summary>
	/// The oldest, in seconds before the validation date, an OCSP response stating no nextUpdate
	/// may be for the CertPath validator to accept it. RFC 6960 sec. 3.2 leaves it to the client to
	/// judge whether thisUpdate is sufficiently recent, and a response without a nextUpdate gives
	/// no other indication of how long it may be relied on. Default is 3600 (one hour, the default
	/// lifetime of a staple in SunJSSE's server cache, so a BCJSSE client accepts such a staple for
	/// as long as a SunJSSE server will offer it); narrow it, or widen it for responders that
	/// pre-produce responses without a nextUpdate. A value that is not a positive integer number of seconds is ignored and the
	/// default used, so a mistyped value cannot turn the bound off. A response that states a nextUpdate is judged by that instead.
	/// </summary>
	public const string OcspMaxResponseAge = "org.bouncycastle.ocsp.max_response_age";

	/// <summary>
	/// The longest OpenPGP ASCII armor header line, in bytes, ArmoredInputStream will accumulate.
	/// The headers are parsed when the stream is constructed, so this bounds what merely wrapping
	/// an untrusted stream can allocate: a "header line" that never reaches a line terminator is
	/// refused rather than read until the heap is gone. Default is 4096, far above the short
	/// Version / Comment lines RFC 9580 sec. 6.2 describes; a value of zero or less is ignored and
	/// the default used.
	/// </summary>
	public const string OpenpgpMaxArmorHeaderLength = "org.bouncycastle.openpgp.max_armor_header_length";

	/// <summary>
	/// The largest number of OpenPGP ASCII armor header lines ArmoredInputStream will accept before
	/// the blank line that ends the header block. Bounds the companion case to
	/// <see cref="Properties.OpenpgpMaxArmorHeaderLength"/>, where each line is short but they never stop
	/// arriving. Default is 64, counting the armor header line itself; a value of zero or less is
	/// ignored and the default used.
	/// </summary>
	public const string OpenpgpMaxArmorHeaders = "org.bouncycastle.openpgp.max_armor_headers";

	/// <summary>
	/// If set to "true", BCPGInputStream rejects a packet whose first Partial Body Length is less than 512 octets, which
	/// RFC 9580 sec. 4.2.1.4 forbids. Off by default, so that messages written by earlier versions of BC with a
	/// partial-body buffer shorter than 512 bytes (which BCPGOutputStream no longer produces) can still be read.
	/// </summary>
	public static readonly string OpenPgpStrictPartialBodyLength = "Org.BouncyCastle.OpenPgp.StrictPartialBodyLength";

	/// <summary>
	/// If set to "true" (the default), verifying an OpenPGP text signature (type 0x01) over data
	/// containing a bare CR - one not followed by a LF - also accepts the signature over the form
	/// releases before 1.87 hashed, in which that CR was hashed as CR LF. The signature is first
	/// checked against the current form, which hashes a bare CR unaltered as GnuPG, GopenPGP,
	/// OpenPGP.js, RNP and most other implementations do (github #2553); signatures are always
	/// generated in the current form. The legacy form is also what Sequoia 2.x generates. Set it
	/// to "false" to accept only the current form, at the cost of no longer verifying text
	/// signatures earlier BC releases (or Sequoia) made over such data. Read via
	/// <see cref="Properties.IsOverrideSet"/>.
	/// </summary>
	public const string OpenpgpTextSigAllowLegacyCr = "org.bouncycastle.openpgp.text_sig_allow_legacy_cr";

	/// <summary>
	/// If set to "true", ArmoredInputStream treats a CR not followed by a LF as a line ending in the
	/// clear text of every cleartext signed message, as releases before 1.87 did: a dash after one is
	/// un-escaped or starts the signature armor, and the CR is returned as LF. Off by default, where
	/// only LF and CR LF end a line and a bare CR is ordinary text, as in RFC 9580 sec. 7 and GnuPG
	/// (github #2553); a message whose armor lines themselves end in a bare CR is read the old way
	/// whatever this is set to. Set it to read cleartext signed messages that an earlier release wrote
	/// over CR-only text under LF or CR LF armor. ArmoredOutputStream always writes the current form.
	/// Read via <see cref="Properties.IsOverrideSet"/>.
	/// </summary>
	public const string OpenpgpCsfBareCrLineEnding = "org.bouncycastle.openpgp.csf_bare_cr_line_ending";

	/// <summary>
	/// If set to "true", the BC PKCS#12 KeyStore will additionally accept (on load only)
	/// SafeBags of type secretBag that use SunJCE's non-standard nested encoding —
	/// a SecretBag whose secretTypeId is pkcs8ShroudedKeyBag and whose secretValue is
	/// an EncryptedPrivateKeyInfo wrapping a PKCS#8 PrivateKeyInfo carrying the raw
	/// secret-key bytes. Off by default; the BC keystore always writes the standards
	/// compliant RFC 7292 sec. 4.2.5 form regardless.
	/// </summary>
	public const string Pkcs12AllowSunSecretKeys = "org.bouncycastle.pkcs12.allow_sun_secret_keys";

	/// <summary>
	/// If set to "true", the BC PKCS#12 KeyStore will load, with a password, a file that has no MacData and
	/// holds content not protected by authenticated encryption (AES-GCM or AES-CCM), such as the MAC-less
	/// stores the JDK writes for store(out, null) or keystore.pkcs12.macAlgorithm=NONE. Off by default:
	/// without a MAC, such content can be added or altered by someone who does not know the password, for
	/// example to add a trusted certificate. The BC keystore always writes a MAC, except for its AES-GCM
	/// store types, whose content is all authenticated.
	/// </summary>
	public const string Pkcs12AllowUnauthenticatedNoMac = "org.bouncycastle.pkcs12.allow_unauthenticated_no_mac";

	/// <summary>
	/// If set to "true", RSA PKCS#1 v1.5 signature verification rejects DigestInfo
	/// encodings whose AlgorithmIdentifier omits the <c>NULL</c> parameters octets
	/// required by RFC 8017 sec. 9.2 / Appendix A.2.4. By default (or "false") the
	/// verifier falls back to accepting that two-byte-shorter encoding for compatibility
	/// with implementations that have historically produced it; setting this property
	/// to "true" disables the fallback so only strictly RFC-compliant signatures verify
	/// (github #2273). Affects both the BC JCE provider's
	/// <c>DigestSignatureSpi</c> and the lightweight <c>RSADigestSigner</c>.
	/// </summary>
	public const string Pkcs1StrictDigestinfo = "org.bouncycastle.pkcs1.strict_digestinfo";

	/// <summary>
	/// Opt-in to the legacy "use the subject CN as a fallback identifier" behaviour
	/// in the BC JSSE provider's hostname verifier and the EST client's
	/// <c>JsseDefaultHostnameAuthorizer</c>. When the property is set to
	/// "true", a TLS server certificate that carries no SAN dNSName entries falls
	/// back to the most specific <c>commonName</c> attribute of the subject DN —
	/// this matches SunJSSE and historical OpenSSL behaviour.
	/// </summary>
	/// <remarks>
	/// Default ("false" / unset) follows RFC 9525 sec. 6.3 (which deprecates CN-based
	/// identity for TLS) and CAB Forum Baseline Requirements 7.1.4.2 (which requires
	/// SAN dNSName entries for publicly-trusted TLS server certs). It also closes a
	/// Name-Constraint bypass surface (the 2026-03 cross-implementation X.509 audit):
	/// a constrained intermediate CA can omit dNSName SAN entries entirely so the
	/// path validator's Name-Constraint dNSName checks never fire, then embed an
	/// attacker-controlled hostname in CN — the verifier would have accepted
	/// the connection. Setting the property "false" (or leaving it unset) disables
	/// this fallback path and both verifiers reject any cert that doesn't carry
	/// a matching SAN identifier.
	/// </remarks>
	public const string JsseHostnameCheckCnFallback = "org.bouncycastle.jsse.hostname_check_cn_fallback";

	/// <summary>
	/// Boolean system property setting the BCJSSE default for TLS 1.3 server named group selection,
	/// read per SSLContext initialisation. Set to "true", connections of that context default to the
	/// server choosing the key share group by its own named group order rather than the client's;
	/// the default ("false" / unset) follows the client's order. A value set on a connection's
	/// BCSSLParameters (useNamedGroupsOrder) still takes precedence over this default.
	/// </summary>
	public const string JsseUseNamedGroupsOrder = "org.bouncycastle.jsse.useNamedGroupsOrder";

	/// <summary>
	/// Boolean system property, read per SSLContext initialisation: set to "true", a BCJSSE SSLEngine of that
	/// context in client mode hands out its handshake work through getDelegatedTask() - one task for the
	/// initial ClientHello and one for each inbound handshake message, each performing that message's
	/// processing and any response flight - rather than doing it inside wrap() and unwrap(). Default false.
	/// </summary>
	public const string JsseClientEnableDelegatedTasks = "org.bouncycastle.jsse.client.enableDelegatedTasks";

	/// <summary>
	/// Boolean system property, read per SSLContext initialisation: set to "true", a BCJSSE SSLEngine of that
	/// context in server mode hands out the work for each inbound handshake message through
	/// getDelegatedTask() rather than doing it inside wrap() and unwrap(). Default false. See
	/// <see cref="Properties.JsseClientEnableDelegatedTasks"/>.
	/// </summary>
	public const string JsseServerEnableDelegatedTasks = "org.bouncycastle.jsse.server.enableDelegatedTasks";

	/// <summary>
	/// Effective bits-of-entropy assumed per real bit when the BC DRBG provider seeds for
	/// a 256-bit security level — used to compute the byte-oriented samples requested from
	/// the underlying entropy source. Defaults to 282 bits (about 0.9 effective bits per
	/// raw bit) and is rounded up to the next whole byte.
	/// </summary>
	public const string DrbgEffective256bitsEntropy = "org.bouncycastle.drbg.effective_256bits_entropy";

	/// <summary>
	/// Fully-qualified name of an <c>EntropySourceProvider</c> class to use as the BC DRBG
	/// provider's seed source. When set, the named class is loaded reflectively and
	/// instantiated in place of the platform default. When unset, the BC DRBG falls back
	/// to the configured <c>securerandom.source</c> or its own background entropy thread.
	/// </summary>
	public const string DrbgEntropySource = "org.bouncycastle.drbg.entropysource";

	/// <summary>
	/// If set to "true", the BC DRBG provider runs a background thread that samples the
	/// platform entropy source on a fixed schedule and feeds the DRBG, rather than
	/// blocking on a fresh sample at each reseed.
	/// </summary>
	public const string DrbgEntropyThread = "org.bouncycastle.drbg.entropy_thread";

	/// <summary>
	/// Pause, in seconds, between background entropy-thread samples (see
	/// <see cref="Properties.DrbgEntropyThread"/>). Parsed as an integer; absent or non-positive values
	/// use the implementation default.
	/// </summary>
	public const string DrbgGatherPauseSecs = "org.bouncycastle.drbg.gather_pause_secs";

	/// <summary>
	/// Controls whether an ASN.1 <c>UTCTime</c> / <c>GeneralizedTime</c> carrying non-DER
	/// contents may be serialized through a <c>DEROutputStream</c>. Reading is always
	/// lenient: a wire value that is valid ASN.1 but not valid DER - for example a UTCTime
	/// without the seconds element ("YYMMDDHHMMZ"), a time terminated with a "+hhmm"/"-hhmm"
	/// offset rather than "Z", or a GeneralizedTime fraction carrying trailing zeros - parses
	/// without complaint into a usable <c>ASN1UTCTime</c> / <c>ASN1GeneralizedTime</c>.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Default (unset or "true") preserves BC's historical pass-through: such a primitive may
	/// be re-emitted unchanged via either BER or DER. Setting this property to "false"
	/// enforces the DER restrictions of X.690 sec. 11.7 / 11.8 (and hence the RFC 5280
	/// sec. 4.1.2.5 profile, which requires seconds and Zulu) on the DER write side: the
	/// primitive's <c>toDERObject()</c> throws an <c>IllegalStateException</c> if it would
	/// emit non-conformant content, so any attempt to write it to a <c>DEROutputStream</c>
	/// fails (github #1973 / #1986). BER serialization is unaffected. Programmatically
	/// constructing a time from a <c>Date</c> always produces DER content, so this setting
	/// only matters for primitives whose contents arrived non-conformant from the wire.
	/// </para><para>
	/// "Lenient" here means legal-but-non-DER formatting. Structurally malformed content is a
	/// separate matter, rejected on read since 1.85 - see <see cref="Properties.Asn1AllowZonelessUtctime"/>, which
	/// makes an exception of exactly one such value.
	/// </para><para>
	/// Setting this property also admits, on read, a day the month it names does not have - the 30th
	/// of February and the like. Such a value is refused by default because the lenient calendar
	/// behind <c>getDate()</c> rolls it into the next month, so what is read back is not what the
	/// encoding carries; OpenSSL refuses it too, while the JDK's own <c>CertificateFactory</c> rolls
	/// it silently, which is the behaviour this property restores.</para>
	/// </remarks>
	public const string Asn1AllowNonDerTime = "org.bouncycastle.asn1.allow_non_der_time";

	/// <summary>Decode the zone-less ASN.1 <c>UTCTime</c> <c>"YYMMDDHHMMSS"</c>.</summary>
	/// <remarks>
	/// <para>
	/// X.680 sec. 47.3 makes the zone mandatory for a UTCTime, so a twelve-digit value carrying
	/// none is not a legal one and, since 1.85, the decoder rejects it along with the rest of the
	/// structurally malformed time content it screens out - non-digit or out-of-range fields, an
	/// illegal length, a missing or garbage zone terminator - with "invalid UTCTime format". That
	/// is raised while the enclosing structure is being read, so a single such field fails the whole
	/// parse: a CMS SignedData whose signing-time attribute lacks its trailing "Z" cannot be loaded
	/// at all, let alone have the rest of its content examined (github #2411).
	/// </para><para>
	/// That one value is nonetheless readable - <see cref="Asn1UtcTime.TimeString"/>
	/// has always carried an explicit branch taking a zone-less value as GMT, so it denotes a real
	/// instant, and it re-encodes unchanged - and it is produced by tools in the field. Setting this
	/// property admits it, and admits nothing else: every other malformed value is still rejected
	/// with the property set, and the zone-less <c>"YYMMDDHHMM"</c> (no seconds) is not admitted
	/// either, <c>getTime()</c> having never been able to read one. <c>GeneralizedTime</c> is
	/// unaffected, its zone being optional to begin with.
	/// </para><para>
	/// The property has to be set for the value to decode: the default is to reject it. Generation
	/// is unaffected, as is DER conformance - the value is still not DER, so writing it through a
	/// <c>DEROutputStream</c> is refused when <see cref="Properties.Asn1AllowNonDerTime"/> is "false". This
	/// property is independent of that one, which governs writing rather than reading. Read via
	/// <see cref="Properties.IsOverrideSet"/>.</para>
	/// </remarks>
	public const string Asn1AllowZonelessUtctime = "org.bouncycastle.asn1.allow_zoneless_utctime";

	/// <summary>
	/// Maximum depth of nested constructed ASN.1 objects the parser will descend before failing
	/// with "maximum nested construction level reached", guarding against stack exhaustion from
	/// deeply nested crafted input. Read as an integer; default 64.
	/// </summary>
	public const string Asn1MaxConsDepth = "org.bouncycastle.asn1.max_cons_depth";

	/// <summary>
	/// Overrides the maximum length accepted for a single definite-length ASN.1 object read from a
	/// stream whose length is not otherwise known. The value is a byte count and may carry a trailing
	/// 'k', 'm' or 'g' multiplier (e.g. "16m"); when unset the limit falls back to the available heap
	/// size. Can also be set per stream via the ASN1InputStream(InputStream, int) constructor.
	/// </summary>
	public static readonly string Asn1MaxLimit = "Org.BouncyCastle.Asn1.MaxLimit";

	/// <summary>
	/// Upper bound (in bits) on the prime modulus p accepted when validating an imported
	/// Diffie-Hellman public key. Validation performs a modular exponentiation / Legendre
	/// computation whose cost is super-linear in the size of p, so an unbounded p taken from a
	/// crafted key encoding would turn key import into a CPU-exhaustion denial of service. The
	/// default (16384) is the analogue of <c>org.bouncycastle.rsa.max_size</c> and is well above
	/// any standardised DH group. The same bound applies to the modulus p of an ElGamal public key,
	/// whose operations cost the same. Read via <see cref="Properties.AsInteger"/>.
	/// </summary>
	public static readonly string DHMaxSize = "Org.BouncyCastle.DH.MaxSize";

	/// <summary>
	/// When set to "true", DH and ElGamal key pair generation accepts a private value length l below twice the
	/// security strength of p (the 2s floor of SP 800-56A Rev3 sec. 5.6.1.1, with the Appendix D strengths of 152,
	/// 176 and 200 bits from 4096, 6144 and 8192-bit p, and SP 800-57's below 4096 bits). l can arrive with parameters taken
	/// from someone else, such as a recipient's public key, and a short l makes the generated private value easy to
	/// recover. Default false; keys that carry a short l can always be read and used.
	/// </summary>
	public static readonly string DHAllowShortPrivateValue = "Org.BouncyCastle.DH.AllowShortPrivateValue";

	/// <summary>
	/// Upper bound (in bits) on the prime modulus p accepted when validating an imported DSA
	/// public key. As with <see cref="Properties.DHMaxSize"/>, validation runs a modular exponentiation whose
	/// cost grows super-linearly in the size of p, so an unbounded p from a crafted encoding is an
	/// import-time CPU-exhaustion vector. Default 16384. Read via <see cref="Properties.AsInteger"/>.
	/// </summary>
	public static readonly string DsaMaxSize = "Org.BouncyCastle.Dsa.MaxSize";

	/// <summary>
	/// Upper bound on the PBKDF2 iteration count honoured when deriving the integrity-MAC key of a
	/// BCFKS keystore during load. The KDF runs on parameters taken from the (not-yet-verified)
	/// keystore, so an unbounded iteration count is a pre-integrity CPU-exhaustion vector. Default
	/// 5,000,000 (the BCFKS writer uses ~51,200). Read via <see cref="Properties.AsInteger"/>.
	/// </summary>
	public const string BcfksMaxItCount = "org.bouncycastle.bcfks.max_it_count";

	/// <summary>
	/// Upper bound, in bytes, on the working memory (~128 * N * r) of the scrypt KDF honoured when
	/// deriving the integrity-MAC key of a BCFKS keystore during load. As with
	/// <see cref="Properties.BcfksMaxItCount"/> the scrypt cost parameters are taken from the not-yet-verified
	/// keystore, so an unbounded cost is a pre-integrity memory-exhaustion vector. Default
	/// 1073741824 (1 GiB); the BCFKS writer uses N=16384, r=8 (~16 MiB). Read via
	/// <see cref="Properties.AsInteger"/>.
	/// </summary>
	public const string BcfksMaxScryptMemory = "org.bouncycastle.bcfks.max_scrypt_memory";

	/// <summary>
	/// The PBKDF2 iteration count the BCFKS keystore uses when writing a file through the
	/// plain <c>KeyStore.store(OutputStream, char[])</c> path - the write-side counterpart of
	/// <see cref="Properties.BcfksMaxItCount"/>, which only bounds what is accepted on load, and the BCFKS
	/// analogue of <see cref="Properties.Pkcs12StoreItCount"/>. Default 51,200 (PBKDF2-HMAC-SHA512), applied to
	/// the integrity MAC key and to the key-encryption keys of the entries. A caller supplying a
	/// <c>BCFKSLoadStoreParameter</c> with its own <c>PBKDFConfig</c> is unaffected.
	/// </summary>
	/// <remarks>
	/// Lowering this trades password-cracking resistance for store/load time, and is only worth
	/// doing where something other than the passphrase carries the confidentiality of the file.
	/// A value outside 1 .. 5,000,000 is ignored and the default used, so a mistyped property fails
	/// towards the default rather than towards a file with no PBE work in it; the upper bound is
	/// the <see cref="Properties.BcfksMaxItCount"/> default, so a file written under this property can always
	/// be read back. Read via <see cref="Properties.AsInteger"/>.
	/// </remarks>
	public const string BcfksStoreItCount = "org.bouncycastle.bcfks.store_it_count";

	/// <summary>
	/// Write BCFKS scrypt parameters with the parallelization parameter p set equal to the block
	/// size r, whatever p the caller's <c>ScryptConfig</c> asked for. Default true.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Releases up to 1.86 derived a BCFKS scrypt key with r in place of p while encoding the
	/// configured p, so a store whose p differed from its r encoded parameters that did not derive
	/// its own keys: a conformant RFC 7914 reader failed it, and BC failed a conformant writer's.
	/// Derivation now follows RFC 7914, and with this property set the written p is made to agree
	/// with what those releases derive, so a store written here is both RFC 7914 correct and
	/// readable by 1.86 and earlier. Clearing it honours the configured p instead, at the cost of
	/// a store that those releases cannot read unless p already equals r.
	/// </para><para>
	/// Reading is unaffected either way - a store written by an earlier release is recognised and
	/// read on its own terms, and the encoded parallelization parameter is what a store written
	/// here is derived with whichever way this is set.
	/// </para><para>
	/// This is transitional: the default is intended to become false once enough of the installed
	/// base is writing parameters that describe themselves, at which point a configured p is
	/// honoured as written. Callers who need that now, and who do not need 1.86 and earlier to read
	/// what they write, can clear it already. Read via <see cref="Properties.IsOverrideSet"/>.</para>
	/// </remarks>
	public const string BcfksScryptPEqR = "org.bouncycastle.bcfks.scrypt_p_eq_r";

	/// <summary>
	/// Upper bound on the PBE iteration count honoured when BC takes that count from an
	/// untrusted encoding: decrypting a PBES2-protected PKCS#8 / PEM private key or PKCS#12
	/// bag, verifying an RFC 9579 PBMAC1, unwrapping a CMS password recipient, and the raw JCA
	/// PBKDF2 provider (both the <c>SecretKeyFactory</c> derivation and the
	/// <c>AlgorithmParameters</c> parse a <c>Cipher</c> performs for PBES2). It also bounds the
	/// legacy PBES1 (PKCS#5 scheme 1) and PKCS#12 PBE families in the raw JCA provider: the
	/// <c>AlgorithmParameters</c> parse, and every <c>Cipher</c>, <c>Mac</c> and
	/// <c>SecretKeyFactory</c> derivation, whichever provider decoded the parameters. In each case the
	/// key-derivation parameters travel inside an unauthenticated container, so an unbounded
	/// count makes processing attacker-supplied material a CPU-exhaustion vector. The PKCS#12
	/// key store derives through the same provider code, so a <see cref="Properties.Pkcs12MaxItCount"/> raised
	/// above this bound needs this one raised too. Default
	/// 10,000,000 - the count RFC 8018 sec. 4.2 names as possibly appropriate for especially
	/// critical keys, so generous enough for deliberately strong settings. Read via
	/// <see cref="Properties.AsInteger"/>.
	/// </summary>
	public static readonly string PbeMaxIterationCount = "Org.BouncyCastle.Pbe.MaxIterationCount";

	/// <summary>
	/// When set to "true", a password-only PBKDF2 key from a SecretKeyFactory used with a Cipher and a
	/// PBEParameterSpec is derived with HMAC-SHA512 whatever PRF the factory was for, as releases 1.80 to 1.86
	/// did, so data encrypted that way by those releases can still be decrypted. Default false: the key's own
	/// PRF is used, for example HMAC-SHA256 for PBKDF2WITHHMACSHA256 and HMAC-SHA1 for PBKDF2.
	/// </summary>
	public const string Pbkdf2LegacyCipherPrf = "org.bouncycastle.pbkdf2.legacy_cipher_prf";

	/// <summary>
	/// Upper bound, in bytes, on the scrypt working memory (~128 * N * r) honoured when decrypting
	/// a PBES2-protected PKCS#8 / PEM private key. As with <see cref="Properties.PbeMaxIterationCount"/> the
	/// scrypt cost travels in the unauthenticated container, so an unbounded cost is a
	/// memory-exhaustion vector. Default 1073741824 (1 GiB). Read via <see cref="Properties.AsInteger"/>.
	/// </summary>
	public static readonly string PbeMaxScryptMemory = "Org.BouncyCastle.Pbe.MaxScryptMemory";

	/// <summary>
	/// Upper bound on the RFC 4211 PKMAC / CMP password-based-MAC iteration count honoured when no
	/// explicit ceiling was supplied to <c>org.bouncycastle.cert.crmf.PKMACBuilder</c>. The count
	/// travels in the (unauthenticated) PBMParameter of an incoming CMP message and drives an
	/// iterated hash, so an unbounded count makes verifying an attacker-supplied message a
	/// CPU-exhaustion vector. Default 10,000,000, generous enough for any legitimate setting. Read
	/// via <see cref="Properties.AsInteger"/>.
	/// </summary>
	public static readonly string PKMacMaxIterationCount = "Org.BouncyCastle.PKMac.MaxIterationCount";

	/// <summary>
	/// Upper bound on the total number of valid-policy-tree nodes retained (across all depth
	/// levels) during PKIX certification-path validation. Certificate policy mapping combined with
	/// the anyPolicy expansion of RFC 5280 6.1.3/6.1.4 can grow the tree multiplicatively per
	/// certificate, so a crafted chain that still chains to a trust anchor could drive the validator
	/// into exponential memory/CPU consumption -- a denial of service of the class of CVE-2023-0464.
	/// The tree size is checked once per certificate and validation is aborted with a
	/// CertPathValidatorException once it exceeds this bound. The default (8192) is far above any
	/// legitimate policy tree (a real chain produces a handful of nodes) and is configurable for
	/// unusual deployments. Read via <see cref="Properties.AsInteger"/>.
	/// </summary>
	public static readonly string X509MaxPolicyNodes = "Org.BouncyCastle.X509.MaxPolicyNodes";

	/// <summary>
	/// Upper bound on the total number of nodes the PKIX certification-path builder visits while
	/// searching for a chain. The builder does a depth-first walk up the PKI graph, bounded per path
	/// by cycle detection and the caller's maxPathLength. Because candidate issuers are matched by
	/// subject name only, a certificate store containing many certificates that share a subject name
	/// without chaining to a trust anchor can make the search explore a large number of partial paths
	/// before it concludes no chain exists. This bound keeps that work predictable: the visited-node
	/// count is checked on entry to each build step and the build is aborted with a
	/// CertPathBuilderException once it exceeds the bound. This is a hardening measure and the
	/// builder-side companion to <see cref="Properties.X509MaxPolicyNodes"/>. The default (262144) is far above
	/// any legitimate build (a real build returns on the first path that chains to an anchor) and is
	/// configurable for unusual cross-certified meshes. Read via <see cref="Properties.AsInteger"/>.
	/// </summary>
	public static readonly string X509MaxCertPathBuildNodes = "Org.BouncyCastle.X509.MaxCertPathBuildNodes";

	/// <summary>
	/// Opt in to the relaxed directoryName name-constraint matching required by GSMA SGP.22 v2.5
	/// (Remote SIM Provisioning), sections 4.5.2.1.0.2 / 4.5.2.1.0.3. When set, a permitted-subtree
	/// RDN is satisfied by any matching subject RDN regardless of position, additional subject
	/// attributes beyond those named in the subtree are tolerated, and a serialNumber RDN is matched
	/// with a startsWith comparison wherever it appears. This is deliberately looser than the
	/// contiguous-prefix DN matching mandated by RFC 5280 7.1, so it defaults to off and must be
	/// enabled explicitly; BC's default validation remains RFC 5280 strict. See github #2327.
	/// Read via <see cref="Properties.IsOverrideSet"/>.
	/// </summary>
	public static readonly string X509Sgp22NameConstraints = "Org.BouncyCastle.X509.Sgp22NameConstraints";

	/// <summary>
	/// Fall back to the legacy lenient parsing of rfc822Name values in X.509 name-constraint checks. By
	/// default the validator is strict about rfc822Name conformance; today that means a tested rfc822Name
	/// that is not a plain local-part@domain mailbox (a display name, a comment, angle brackets, or a
	/// domain with characters no host name has) is rejected when email constraints apply, as is one
	/// with more than one '@', which is ambiguous (RFC 5321 sec. 4.1.2
	/// allows '@' inside a quoted local part, so the domain is not simply the text after the first '@',
	/// and a wrong split could evade a constraint). When this property is set, that strictness (and any
	/// future rfc822Name conformance strictness) is disabled and the historical permissive parsing is used
	/// instead. Strict is the default; set this only to restore the old behaviour. This is a safety valve,
	/// not a recommended mode. Read via <see cref="Properties.IsOverrideSet"/>.
	/// </summary>
	public static readonly string X509AllowLenientRfc822Name = "Org.BouncyCastle.X509.AllowLenientRfc822Name";

	/// <summary>
	/// If set to "true", the certificate parser (TBSCertificate and everything built on it, such as
	/// the X.509 CertificateFactory) will accept a certificate whose issuer is an empty distinguished
	/// name. RFC 5280 sec. 4.1.2.4 requires the issuer field to contain a non-empty DN and the parser
	/// rejects an empty one by default, but some non-PKIX certificate profiles - notably the libp2p
	/// TLS profile, which uses a self-signed certificate purely as a peer-identity carrier - place no
	/// requirements on the issuer and such certificates are in circulation. This is a read-side
	/// concession only: certificate generation still requires a non-empty issuer unconditionally, and
	/// X509CertificateReviewer reports the empty issuer whether or not the property is set. Read via
	/// <see cref="Properties.IsOverrideSet"/>.
	/// </summary>
	public static readonly string X509AllowEmptyIssuerCert = "Org.BouncyCastle.X509.AllowEmptyIssuerCert";

	/// <summary>
	/// Opt in to short AEAD authentication tags for AES-GCM parameters. RFC 5084 constrains the
	/// AES-GCM ICV (tag) length carried in <c>GCMParameters</c> to 12..16 octets (96..128 bits), and
	/// BC enforces that by default. When this property is set, <c>GCMParameters</c> additionally
	/// accepts tags down to the NIST SP 800-38D minimum of 4 octets (32 bits; SP 800-38D sec. 5.2.1.2
	/// permits a 32-bit tag for limited applications). Short tags weaken integrity protection, so this
	/// defaults to off and must be enabled explicitly; anything below 4 octets or above 16 octets is
	/// still rejected. Read via <see cref="Properties.IsOverrideSet"/>.
	/// </summary>
	public const string GcmAllowShortTags = "org.bouncycastle.gcm.allow_short_tags";

	/// <summary>
	/// Opt in to handling legacy version 0/1 BKS keystores. Those stores derive the HMAC integrity
	/// key at only the digest size in bits (a 16-bit key for SHA-1; CVE-2018-5382), which is
	/// brute-forceable offline, so by default the default <c>BKS</c> keystore type refuses to load
	/// them and only writes the current version 2 format. Set this property to read or create the
	/// weak legacy format (e.g. to migrate an old store); it also gates registration of the separate
	/// <c>BKS-V1</c> keystore type. Read via <see cref="Properties.IsOverrideSet"/>.
	/// </summary>
	public const string BksEnableV1 = "org.bouncycastle.bks.enable_v1";

	/// <summary>
	/// Upper bound on the PKCS#12-PBE iteration count honoured when loading a BKS keystore. The
	/// count drives the integrity-MAC key derivation in <c>BcKeyStoreSpi.engineLoad</c> (and the
	/// per-entry sealed-key decryption), and is read from the (not-yet-verified) keystore ahead of
	/// the HMAC integrity check, so an unbounded value is a pre-integrity CPU-exhaustion vector -
	/// the analogue of <see cref="Properties.BcfksMaxItCount"/> / <see cref="Properties.Pkcs12MaxItCount"/> for the BKS
	/// format (the sibling UBER store already caps its own count). Default 1048576 (<c>1 &lt;&lt; 20</c>); the
	/// BKS writer uses ~1024-2047. Read via <see cref="Properties.AsInteger"/>.
	/// </summary>
	public const string BksMaxItCount = "org.bouncycastle.bks.max_it_count";

	/// <summary>
	/// Upper bound on the bcrypt round count honoured when decrypting an encrypted OpenSSH v1
	/// private key. The count is read from the key's kdfoptions, which arrive unauthenticated, and
	/// drives the KDF before anything about the key has been verified, so an unbounded value is a
	/// pre-integrity CPU-exhaustion vector - the OpenSSH analogue of <see cref="Properties.BcfksMaxItCount"/> /
	/// <see cref="Properties.Pkcs12MaxItCount"/>. A round costs several milliseconds, so the 2^31-1 the wire
	/// format allows is worth CPU-months from a key file of a few hundred bytes. Reached only when
	/// a passphrase is supplied, i.e. on the key-import path. Default 1048576 (<c>1 &lt;&lt; 20</c>); ssh-keygen
	/// defaults to 16 and its -a option is rarely taken far beyond a few hundred. Read via
	/// <see cref="Properties.AsInteger"/>.
	/// </summary>
	public const string OpensshMaxRounds = "org.bouncycastle.openssh.max_rounds";

	/// <summary>
	/// Upper bound on the field size m accepted when building a characteristic-2 (F2m) elliptic curve.
	/// The field polynomial is evaluated when the curve is constructed, and the cost grows with m, so
	/// an unbounded value taken from a certificate's or key's explicit EC parameters is an import-time
	/// CPU-exhaustion vector (CVE-2024-29857). Default 1142 (twice the 571 of the largest standardised
	/// binary curve, B-571/K-571); a larger m is rejected with an <c>IllegalArgumentException</c>.
	/// Read via <see cref="Properties.AsInteger"/>.
	/// </summary>
	public const string EcMaxF2mFieldSize = "org.bouncycastle.ec.max_f2m_field_size";

	/// <summary>
	/// Maximum depth of nested <c>multipart/*</c> content the S/MIME canonicalisers will descend
	/// before failing, the MIME analogue of <see cref="Properties.Asn1MaxConsDepth"/>. Each level of nesting in
	/// the signed half of an inbound <c>multipart/signed</c> costs a stack frame in
	/// <c>SMIMEUtil.outputBodyPart</c> plus the frames JavaMail spends resolving the part, so an
	/// unbounded depth turns a few hundred KB of crafted mail into a <c>StackOverflowError</c>.
	/// RFC 8551 sec. 3.1 requires an agent to receive nested S/MIME but does not require unbounded
	/// depth. Default 64; real mail nests two or three deep. Read via <see cref="Properties.AsInteger"/>.
	/// </summary>
	public const string MimeMaxDepth = "org.bouncycastle.mime.max_depth";

	/// <summary>
	/// Whether a CMS key agreement recipient, having failed to unwrap the content-encryption key with the
	/// RFC 5753 derivation, may retry with the raw user keying material as the KDF's SharedInfo.
	/// </summary>
	/// <remarks>
	/// RFC 5753 sec. 7.2 fixes the SharedInfo of the ECDH and 1-Pass ECMQV KDF as the DER-encoded
	/// ECC-CMS-SharedInfo, which carries the ukm (the addedukm for ECMQV) as its entityUInfo. Some senders
	/// feed the KDF the ukm itself instead, and BC did so for ECMQV from 1.53 to 1.86. Default (unset or
	/// "true") keeps that retry, so such messages remain readable; set to "false" to accept only the
	/// RFC 5753 form (and, for the SHA-1 KDF schemes, the RFC 3278 form that preceded it). Read via
	/// <see cref="Properties.IsOverrideSet"/>.
	/// </remarks>
	public static readonly string CmsAllowLegacyKeyAgreeKdf = "Org.BouncyCastle.Cms.AllowLegacyKeyAgreeKdf";

	/// <summary>
	/// The largest number of distinct digest algorithms BC will compute over the content of one
	/// SignedData message: the content digests CMSSignedData computes while its signers are verified
	/// (one per digest algorithm, shared by the signers using it) and the digest calculators
	/// CMSSignedDataParser runs over the content for the message's digestAlgorithms field. Each
	/// algorithm beyond the limit raises a CMSException. Unset or 0, the default, leaves the number
	/// unlimited, so the work a sender can demand is the content length times the algorithms it
	/// names. Read via <see cref="Properties.AsInteger"/>.
	/// </summary>
	public const string CmsMaxDigestAlgorithms = "org.bouncycastle.cms.max_digest_algorithms";

	/// <summary>
	/// Whether a CMS AuthenticatedData message without authenticated attributes may carry a non-zero
	/// initialisation vector for a CBC-MAC (des-ede3-cbc or rc2-cbc as its macAlgorithm). Default false.
	/// </summary>
	/// <remarks>
	/// RFC 5652 sec. 9.2 makes the eContent octets alone the MAC input when authAttrs are absent, so
	/// nothing covers the IV carried in the macAlgorithm parameters: the same difference XORed into the
	/// IV and the first content block leaves a CBC-MAC unchanged. BC therefore writes these MACs with a
	/// zero IV and refuses a non-zero one when authenticated attributes are absent; set to "true" to read
	/// such messages, as written by BC before 1.87, accepting that their first eight content bytes are
	/// not protected. A message with authenticated attributes is unaffected, as those bind the content.
	/// </remarks>
	public const string CmsAllowUnauthenticatedCbcMacIv = "org.bouncycastle.cms.allow_unauthenticated_cbc_mac_iv";

	/// <summary>The largest SEED, in bytes, accepted in an LMS or HSS private key encoding. Default 1024.</summary>
	/// <remarks>
	/// SP 800-208 sec. 6.1 makes SEED n bytes (24 or 32 for the defined parameter sets), so the default is far
	/// above any legitimate value; the bound keeps what a decoder commits to on the strength of a length field
	/// read from untrusted data finite. A value below the parameter set's n is ignored, since SEED may not be
	/// shorter than that.
	/// </remarks>
	public static readonly string LmsMaxSeedLength = "Org.BouncyCastle.Lms.MaxSeedLength";

	/// <summary>
	/// Whether XMSS and XMSS^MT signatures under the SP 800-208 n = 24 parameter sets (SHA-256/192 and
	/// SHAKE256/192) are verified the way BC 1.87 and earlier computed them. Default false.
	/// </summary>
	/// <remarks>
	/// Those releases prefixed the keyed hash functions of these sets with toByte(x, 24) rather than the
	/// toByte(x, 4) SP 800-208 sec. 5.2 and 5.4 specify, so their signatures verify under no other
	/// implementation, and a public key carries the same parameter set identifier either way, so nothing
	/// in a key or a signature says which of the two it was made with. A signature is always verified as
	/// SP 800-208 specifies first; set to "true" to have one that fails that way tried again the legacy
	/// way, so both kinds verify. Default false, leaving signatures made by those releases rejected.
	/// Signing is unaffected: a private key
	/// written by those releases is recognised from its encoding and goes on signing the way its public
	/// key requires, and a new key is always generated the SP 800-208 way. Read via
	/// <see cref="Properties.IsOverrideSet"/>.
	/// </remarks>
	public const string XmssVerifyLegacyN24 = "org.bouncycastle.xmss.verify_legacy_n24";

	/// <summary>
	/// Whether a time-stamp token whose signing-time signed attribute disagrees with the genTime of its
	/// TSTInfo passes validation. Default false.
	/// </summary>
	/// <remarks>
	/// Both values are the TSA's own statement of when the token was produced, so a genuine RFC 3161 token
	/// carries either no signing-time attribute or one within the token's accuracy of genTime. Such a token
	/// still constructs, so it can be examined, but <c>TimeStampToken.validate()</c> rejects it when the
	/// two differ by more than the accuracy plus a one minute allowance; set to "true" to have validation
	/// pass regardless. Read via <see cref="Properties.IsOverrideSet"/>.
	/// </remarks>
	public static readonly string TspAllowInconsistentSigningTime = "Org.BouncyCastle.Tsp.AllowInconsistentSigningTime";

	/// <summary>
	/// The hash algorithms <c>TimeStampToken.validate(SignerInformationVerifier)</c> accepts for a token's message
	/// imprint, as a comma separated list of digest names or dotted OIDs (for example "SHA-256,SHA-384,SHA-512").
	/// If not set, <c>TSPAlgorithms.ALLOWED</c> is used. Read via <see cref="Properties.AsKeySet"/>.
	/// </summary>
	public static readonly string TspAllowedImprintAlgorithms = "Org.BouncyCastle.Tsp.AllowedImprintAlgorithms";

	/// <summary>
	/// Selects the crypto services constraint <c>CryptoServicesRegistrar</c> installs at start-up when
	/// no other is set: "nist" for the NIST IR 8547 timetable on the quantum-vulnerable public-key
	/// algorithms (deprecated after 2030, disallowed after 2035 except for verification and decryption),
	/// "log" to log their use, "legacy" to refuse them for anything but verification and decryption,
	/// "reject" to refuse them outright, and "none" - the default when unset - for no constraint (see
	/// <c>QuantumVulnerableConstraint.forPolicy(String)</c>). A constraint installed this way can be
	/// replaced through <c>CryptoServicesRegistrar.setServicesConstraints()</c> only when
	/// <see cref="Properties.ConstraintsAllowOverride"/> is set. An unrecognised value is logged as a warning and
	/// no constraint is installed. Read once, via <see cref="Properties.GetPropertyValue"/>, when
	/// <c>CryptoServicesRegistrar</c> is loaded.
	/// </summary>
	public const string ConstraintsQuantumVulnerable = "org.bouncycastle.constraints.quantum_vulnerable";

	/// <summary>
	/// Set to "true" to let <c>CryptoServicesRegistrar.setServicesConstraints()</c> replace a constraint
	/// installed from a property at start-up, such as <see cref="Properties.ConstraintsQuantumVulnerable"/>; otherwise
	/// such an attempt is logged and ignored. Read via <see cref="Properties.IsOverrideSet"/>.
	/// </summary>
	public const string ConstraintsAllowOverride = "org.bouncycastle.constraints.allow_override";

	/// <summary>
	/// Set to "true" for a deployment that uses one SM9 encryption user key for both the SM9 KEM
	/// and SM9 public-key decryption. By default an SM9 encryption user key is held, within the
	/// copy of the library in use (one per class loader that loads it), to the first of the two it
	/// is used for, and refused for the other; the key is recognised by its value, so the same key
	/// rebuilt as a new object is held to the same use
	/// (see <c>SM9EncPrivateKeyParameters.recordUsage(int)</c>). Setting the property turns that
	/// check off, and nothing is recorded while it is set; a key declared for one of the two when
	/// it was derived or imported is still held to that one. Read via
	/// <see cref="Properties.IsOverrideSet"/> each time a key is handed to the KEM or to
	/// decryption.
	/// </summary>
	public const string Sm9AllowMultiUse = "org.bouncycastle.sm9.allow_multi_use";

	static partial void Own(string propertyName, ref string value);

	private Properties() {
	}

	private static readonly ThreadLocal<object> threadProperties = new ThreadLocal<object>();

	/// <summary>Return whether a particular override has been set to true.</summary>
	/// <param name="propertyName">the property name for the override.</param>
	/// <returns>true if the property is set to "true", false otherwise.</returns>
	public static bool IsOverrideSet(string propertyName) {
		try {
			return IsSetTrue(GetPropertyValue(propertyName));
		}
		catch (AccessControlException e) {
			return false;
		}
	}

	/// <summary>Return whether a particular override has been set to true.</summary>
	/// <param name="propertyName">the property name for the override.</param>
	/// <returns>true if the property is set to "true", false otherwise.</returns>
	public static bool IsOverrideSet(string propertyName, bool defIsTrue) {
		try {
			string value = GetPropertyValue(propertyName);
			if (value == null) {
				return defIsTrue;
			}
			else {
				return IsSetTrue(value);
			}
		}
		catch (AccessControlException e) {
			return false;
		}
	}

	/// <summary>Return whether a particular override has been set to false.</summary>
	/// <param name="propertyName">the property name for the override.</param>
	/// <param name="isTrue">true if the override should be true, false otherwise.</param>
	/// <returns>true if the property is set to the value of isTrue, false otherwise.</returns>
	public static bool IsOverrideSetTo(string propertyName, bool isTrue) {
		try {
			string propertyValue = GetPropertyValue(propertyName);
			if (isTrue) {
				return IsSetTrue(propertyValue);
			}
			return IsSetFalse(propertyValue);
		}
		catch (AccessControlException e) {
			return false;
		}
	}

	/// <summary>Enable the specified override property for the current thread only.</summary>
	/// <param name="propertyName">the property name for the override.</param>
	/// <param name="enable">true if the override should be enabled, false if it should be disabled.</param>
	/// <returns>true if the override was already set true, false otherwise.</returns>
	public static bool SetThreadOverride(string propertyName, bool enable) {
		bool isSet = IsOverrideSet(propertyName);
		Map<object, object> localProps = (Map<object, object>)(object)threadProperties.Get();
		if (localProps == null) {
			localProps = new HashMap<object, object>();
			threadProperties.Set(localProps);
		}
		localProps.Put(propertyName, enable ? "true" : "false");
		return isSet;
	}

	/// <summary>Remove any value for the specified override property for the current thread only.</summary>
	/// <param name="propertyName">the property name for the override.</param>
	/// <returns>true if the override was already set true in thread local, false otherwise.</returns>
	public static bool RemoveThreadOverride(string propertyName) {
		Map<object, object> localProps = (Map<object, object>)(object)threadProperties.Get();
		if (localProps != null) {
			string p = (string)localProps.Remove(propertyName);
			if (p != null) {
				if (localProps.IsEmpty()) {
					threadProperties.Remove();
				}
				return "true".Equals(Strings.ToLowerCase(p));
			}
		}
		return false;
	}

	/// <summary>Return propertyName as an integer, defaultValue used if not defined.</summary>
	/// <param name="propertyName">name of property.</param>
	/// <param name="defaultValue">integer to return if property not defined.</param>
	/// <returns>value of property, or default if not found, as an int.</returns>
	public static int AsInteger(string propertyName, int defaultValue) {
		string p = GetPropertyValue(propertyName);
		if (p != null) {
			return Integer.ParseInt(p);
		}
		return defaultValue;
	}

	/// <summary>Return propertyName as a BigInteger.</summary>
	/// <param name="propertyName">name of property.</param>
	/// <returns>value of property as a BigInteger, null if not defined.</returns>
	public static BigInteger AsBigInteger(string propertyName) {
		string p = GetPropertyValue(propertyName);
		if (p != null) {
			return new BigInteger(p);
		}
		return null;
	}

	public static Set<string> AsKeySet(string propertyName) {
		Set<string> set = new HashSet<string>();
		string p = GetPropertyValue(propertyName);
		if (p != null) {
			StringTokenizer sTok = new StringTokenizer(p, ",");
			while (sTok.HasMoreElements()) {
				set.Add(Strings.ToLowerCase(sTok.NextToken()).TrimAscii());
			}
		}
		return Org.BouncyCastle.Sharpen.Collections.UnmodifiableSet(set);
	}

	/// <summary>
	/// Return the String value of the property propertyName. Property valuation
	/// starts with java.security, then thread local, then system properties.
	/// </summary>
	/// <param name="propertyName">name of property.</param>
	/// <returns>value of property as a String, null if not defined.</returns>
	public static string GetPropertyValue(string propertyName) {
		Map<object, object> localProps = (Map<object, object>)(object)threadProperties.Get();
		if (localProps != null) {
			string p = (string)localProps.Get(propertyName);
			if (p != null) {
				return p;
			}
		}
		string own = null;
		Own(propertyName, ref own);
		return own ?? JavaSystem.GetProperty(propertyName);
	}

	public static string GetPropertyValue(string propertyName, string defValue) {
		string rv = GetPropertyValue(propertyName);
		if (rv == null) {
			return defValue;
		}
		return rv;
	}

	private static bool IsSetFalse(string p) {
		if (p == null || p.Length != 5) {
			return false;
		}
		return (p[0] == 'f' || p[0] == 'F') && (p[1] == 'a' || p[1] == 'A') && (p[2] == 'l' || p[2] == 'L') && (p[3] == 's' || p[3] == 'S') && (p[4] == 'e' || p[4] == 'E');
	}

	private static bool IsSetTrue(string p) {
		if (p == null || p.Length != 4) {
			return false;
		}
		return (p[0] == 't' || p[0] == 'T') && (p[1] == 'r' || p[1] == 'R') && (p[2] == 'u' || p[2] == 'U') && (p[3] == 'e' || p[3] == 'E');
	}
}
