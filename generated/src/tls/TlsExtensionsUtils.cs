namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using Integers = Org.BouncyCastle.Utilities.Integers;
using X500Name = Org.BouncyCastle.Asn1.X509.X509Name;

public partial class TlsExtensionsUtilities {
	public static readonly int? EXT_application_layer_protocol_negotiation = Integers.ValueOf(ExtensionType.application_layer_protocol_negotiation);

	public static readonly int? EXT_certificate_authorities = Integers.ValueOf(ExtensionType.certificate_authorities);

	public static readonly int? EXT_client_certificate_type = Integers.ValueOf(ExtensionType.client_certificate_type);

	public static readonly int? EXT_client_certificate_url = Integers.ValueOf(ExtensionType.client_certificate_url);

	public static readonly int? EXT_compress_certificate = Integers.ValueOf(ExtensionType.compress_certificate);

	public static readonly int? EXT_connection_id = Integers.ValueOf(ExtensionType.connection_id);

	public static readonly int? EXT_cookie = Integers.ValueOf(ExtensionType.cookie);

	public static readonly int? EXT_early_data = Integers.ValueOf(ExtensionType.early_data);

	public static readonly int? EXT_ec_point_formats = Integers.ValueOf(ExtensionType.ec_point_formats);

	public static readonly int? EXT_encrypt_then_mac = Integers.ValueOf(ExtensionType.encrypt_then_mac);

	public static readonly int? EXT_extended_master_secret = Integers.ValueOf(ExtensionType.extended_master_secret);

	public static readonly int? EXT_heartbeat = Integers.ValueOf(ExtensionType.heartbeat);

	public static readonly int? EXT_key_share = Integers.ValueOf(ExtensionType.key_share);

	public static readonly int? EXT_max_fragment_length = Integers.ValueOf(ExtensionType.max_fragment_length);

	public static readonly int? EXT_oid_filters = Integers.ValueOf(ExtensionType.oid_filters);

	public static readonly int? EXT_padding = Integers.ValueOf(ExtensionType.padding);

	public static readonly int? EXT_post_handshake_auth = Integers.ValueOf(ExtensionType.post_handshake_auth);

	public static readonly int? EXT_pre_shared_key = Integers.ValueOf(ExtensionType.pre_shared_key);

	public static readonly int? EXT_psk_key_exchange_modes = Integers.ValueOf(ExtensionType.psk_key_exchange_modes);

	public static readonly int? EXT_record_size_limit = Integers.ValueOf(ExtensionType.record_size_limit);

	public static readonly int? EXT_server_certificate_type = Integers.ValueOf(ExtensionType.server_certificate_type);

	public static readonly int? EXT_server_name = Integers.ValueOf(ExtensionType.server_name);

	public static readonly int? EXT_signature_algorithms = Integers.ValueOf(ExtensionType.signature_algorithms);

	public static readonly int? EXT_signature_algorithms_cert = Integers.ValueOf(ExtensionType.signature_algorithms_cert);

	public static readonly int? EXT_status_request = Integers.ValueOf(ExtensionType.status_request);

	public static readonly int? EXT_status_request_v2 = Integers.ValueOf(ExtensionType.status_request_v2);

	public static readonly int? EXT_supported_groups = Integers.ValueOf(ExtensionType.supported_groups);

	public static readonly int? EXT_supported_versions = Integers.ValueOf(ExtensionType.supported_versions);

	public static readonly int? EXT_truncated_hmac = Integers.ValueOf(ExtensionType.truncated_hmac);

	public static readonly int? EXT_trusted_ca_keys = Integers.ValueOf(ExtensionType.trusted_ca_keys);

	public static System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> EnsureExtensionsInitialised(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		return Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions_ == null ? new Hashtable<object, object>() : extensions_);
	}

	/// <summary>
	/// Drop the "status_request" / "status_request_v2" echoes a stored session may be carrying, for a
	/// server about to replay that session's extensions on an abbreviated handshake.
	/// </summary>
	/// <remarks>
	/// The echo announces a CertificateStatus message to follow, and an abbreviated handshake sends
	/// neither a Certificate nor a CertificateStatus - so replaying it leaves the client with an
	/// extension that answers nothing, and one the resuming ClientHello may not even have offered.
	/// RFC 5246 sec. 7.4.1.4 has a client abort with unsupported_extension over an extension it did
	/// not request, so this is not something to leave to the client's forbearance.
	/// </remarks>
	internal static void RemoveStatusRequestExtensions(Hashtable<object, object> extensions) {
		if (extensions != null) {
			extensions.Remove(EXT_status_request);
			extensions.Remove(EXT_status_request_v2);
		}
	}

	/// <param name="protocolNameList">a <c>Vector</c> of <see cref="ProtocolName"/></param>
	public static void AddAlpnExtensionClient(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ProtocolName> protocolNameList) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		Vector<object> protocolNameList_ = Org.BouncyCastle.Sharpen.NetCollections.From(protocolNameList, (Vector<object>)null);
		extensions_.Put(EXT_application_layer_protocol_negotiation, CreateAlpnExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ProtocolName>(protocolNameList_)));
	}

	public static void AddAlpnExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, ProtocolName protocolName) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_application_layer_protocol_negotiation, CreateAlpnExtensionServer(protocolName));
	}

	public static void AddCertificateAuthoritiesExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.X509.X509Name> authorities) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		Vector<object> authorities_ = Org.BouncyCastle.Sharpen.NetCollections.From(authorities, (Vector<object>)null);
		extensions_.Put(EXT_certificate_authorities, CreateCertificateAuthoritiesExtension(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.X509.X509Name>(authorities_)));
	}

	public static void AddClientCertificateTypeExtensionClient(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, short[] certificateTypes) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_client_certificate_type, CreateCertificateTypeExtensionClient(certificateTypes));
	}

	public static void AddClientCertificateTypeExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, short certificateType) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_client_certificate_type, CreateCertificateTypeExtensionServer(certificateType));
	}

	public static void AddClientCertificateUrlExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_client_certificate_url, CreateClientCertificateUrlExtension());
	}

	public static void AddCompressCertificateExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, int[] algorithms) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_compress_certificate, CreateCompressCertificateExtension(algorithms));
	}

	public static void AddConnectionIDExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, byte[] connectionID) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_connection_id, CreateConnectionIDExtension(connectionID));
	}

	public static void AddCookieExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, byte[] cookie) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_cookie, CreateCookieExtension(cookie));
	}

	public static void AddEarlyDataIndication(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_early_data, CreateEarlyDataIndication());
	}

	public static void AddEarlyDataMaxSize(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, long maxSize) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_early_data, CreateEarlyDataMaxSize(maxSize));
	}

	public static void AddEmptyExtensionData(Hashtable<object, object> extensions, int? extType) {
		extensions.Put(extType, CreateEmptyExtensionData());
	}

	public static void AddEncryptThenMacExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_encrypt_then_mac, CreateEncryptThenMacExtension());
	}

	public static void AddExtendedMasterSecretExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_extended_master_secret, CreateExtendedMasterSecretExtension());
	}

	public static void AddHeartbeatExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, HeartbeatExtension heartbeatExtension) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_heartbeat, CreateHeartbeatExtension(heartbeatExtension));
	}

	public static void AddKeyShareClientHello(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.KeyShareEntry> clientShares) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		Vector<object> clientShares_ = Org.BouncyCastle.Sharpen.NetCollections.From(clientShares, (Vector<object>)null);
		extensions_.Put(EXT_key_share, CreateKeyShareClientHello(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.KeyShareEntry>(clientShares_)));
	}

	public static void AddKeyShareHelloRetryRequest(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, int namedGroup) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_key_share, CreateKeyShareHelloRetryRequest(namedGroup));
	}

	public static void AddKeyShareServerHello(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, KeyShareEntry serverShare) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_key_share, CreateKeyShareServerHello(serverShare));
	}

	public static void AddMaxFragmentLengthExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, short maxFragmentLength) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_max_fragment_length, CreateMaxFragmentLengthExtension(maxFragmentLength));
	}

	public static void AddOidFiltersExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, System.Collections.Generic.IDictionary<global::Org.BouncyCastle.Asn1.DerObjectIdentifier,System.Byte[]> filters) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		Hashtable<object, object> filters_ = Org.BouncyCastle.Sharpen.NetCollections.From(filters, (Hashtable<object, object>)null);
		extensions_.Put(EXT_oid_filters, CreateOidFiltersExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<global::Org.BouncyCastle.Asn1.DerObjectIdentifier,System.Byte[]>(filters_)));
	}

	public static void AddPaddingExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, int dataLength) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_padding, CreatePaddingExtension(dataLength));
	}

	public static void AddPostHandshakeAuthExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_post_handshake_auth, CreatePostHandshakeAuthExtension());
	}

	public static void AddPreSharedKeyClientHello(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, OfferedPsks offeredPsks) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_pre_shared_key, CreatePreSharedKeyClientHello(offeredPsks));
	}

	public static void AddPreSharedKeyServerHello(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, int selectedIdentity) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_pre_shared_key, CreatePreSharedKeyServerHello(selectedIdentity));
	}

	public static void AddPskKeyExchangeModesExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, short[] modes) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_psk_key_exchange_modes, CreatePskKeyExchangeModesExtension(modes));
	}

	public static void AddRecordSizeLimitExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, int recordSizeLimit) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_record_size_limit, CreateRecordSizeLimitExtension(recordSizeLimit));
	}

	public static void AddServerCertificateTypeExtensionClient(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, short[] certificateTypes) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_server_certificate_type, CreateCertificateTypeExtensionClient(certificateTypes));
	}

	public static void AddServerCertificateTypeExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, short certificateType) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_server_certificate_type, CreateCertificateTypeExtensionServer(certificateType));
	}

	public static void AddServerNameExtensionClient(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ServerName> serverNameList) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		Vector<object> serverNameList_ = Org.BouncyCastle.Sharpen.NetCollections.From(serverNameList, (Vector<object>)null);
		extensions_.Put(EXT_server_name, CreateServerNameExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ServerName>(serverNameList_)));
	}

	public static void AddServerNameExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_server_name, CreateServerNameExtensionServer());
	}

	public static void AddSignatureAlgorithmsExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> supportedSignatureAlgorithms) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		Vector<object> supportedSignatureAlgorithms_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithms, (Vector<object>)null);
		extensions_.Put(EXT_signature_algorithms, CreateSignatureAlgorithmsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithms_)));
	}

	public static void AddSignatureAlgorithmsCertExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> supportedSignatureAlgorithms) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		Vector<object> supportedSignatureAlgorithms_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithms, (Vector<object>)null);
		extensions_.Put(EXT_signature_algorithms_cert, CreateSignatureAlgorithmsCertExtension(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithms_)));
	}

	public static void AddStatusRequestExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, CertificateStatusRequest statusRequest) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_status_request, CreateStatusRequestExtension(statusRequest));
	}

	public static void AddStatusRequestV2Extension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.CertificateStatusRequestItemV2> statusRequestV2) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		Vector<object> statusRequestV2_ = Org.BouncyCastle.Sharpen.NetCollections.From(statusRequestV2, (Vector<object>)null);
		extensions_.Put(EXT_status_request_v2, CreateStatusRequestV2Extension(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.CertificateStatusRequestItemV2>(statusRequestV2_)));
	}

	public static void AddSupportedGroupsExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, System.Collections.Generic.IList<System.Int32> namedGroups) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		Vector<object> namedGroups_ = Org.BouncyCastle.Sharpen.NetCollections.From(namedGroups, (Vector<object>)null);
		extensions_.Put(EXT_supported_groups, CreateSupportedGroupsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(namedGroups_)));
	}

	public static void AddSupportedGroupsExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, int[] namedGroups) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_supported_groups, CreateSupportedGroupsExtension(namedGroups));
	}

	public static void AddSupportedPointFormatsExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, short[] ecPointFormats) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_ec_point_formats, CreateSupportedPointFormatsExtension(ecPointFormats));
	}

	public static void AddSupportedVersionsExtensionClient(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, ProtocolVersion[] versions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_supported_versions, CreateSupportedVersionsExtensionClient(versions));
	}

	public static void AddSupportedVersionsExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, ProtocolVersion selectedVersion) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_supported_versions, CreateSupportedVersionsExtensionServer(selectedVersion));
	}

	public static void AddTruncatedHmacExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_truncated_hmac, CreateTruncatedHmacExtension());
	}

	public static void AddTrustedCAKeysExtensionClient(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.TrustedAuthority> trustedAuthoritiesList) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		Vector<object> trustedAuthoritiesList_ = Org.BouncyCastle.Sharpen.NetCollections.From(trustedAuthoritiesList, (Vector<object>)null);
		extensions_.Put(EXT_trusted_ca_keys, CreateTrustedCAKeysExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.TrustedAuthority>(trustedAuthoritiesList_)));
	}

	public static void AddTrustedCAKeysExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_trusted_ca_keys, CreateTrustedCAKeysExtensionServer());
	}

	/// <returns>a <c>Vector</c> of <see cref="ProtocolName"/></returns>
	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ProtocolName> GetAlpnExtensionClient(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_application_layer_protocol_negotiation);
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ProtocolName>(extensionData == null ? null : Org.BouncyCastle.Sharpen.NetCollections.From(ReadAlpnExtensionClient(extensionData), (Vector<object>)null));
	}

	public static ProtocolName GetAlpnExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_application_layer_protocol_negotiation);
		return extensionData == null ? null : ReadAlpnExtensionServer(extensionData);
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.X509.X509Name> GetCertificateAuthoritiesExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_certificate_authorities);
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.X509.X509Name>(extensionData == null ? null : Org.BouncyCastle.Sharpen.NetCollections.From(ReadCertificateAuthoritiesExtension(extensionData), (Vector<object>)null));
	}

	public static short[] GetClientCertificateTypeExtensionClient(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_client_certificate_type);
		return extensionData == null ? null : ReadCertificateTypeExtensionClient(extensionData);
	}

	public static short GetClientCertificateTypeExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_client_certificate_type);
		return extensionData == null ? (short)unchecked((short)(-1)) : ReadCertificateTypeExtensionServer(extensionData);
	}

	/// <remarks>Deprecated. Use version without defaultValue instead</remarks>
	public static short GetClientCertificateTypeExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, short defaultValue) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_client_certificate_type);
		return extensionData == null ? defaultValue : ReadCertificateTypeExtensionServer(extensionData);
	}

	public static int[] GetCompressCertificateExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_compress_certificate);
		return extensionData == null ? null : ReadCompressCertificateExtension(extensionData);
	}

	public static byte[] GetConnectionIDExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_connection_id);
		return extensionData == null ? null : ReadConnectionIDExtension(extensionData);
	}

	public static byte[] GetCookieExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_cookie);
		return extensionData == null ? null : ReadCookieExtension(extensionData);
	}

	public static long GetEarlyDataMaxSize(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_early_data);
		return extensionData == null ? -1L : ReadEarlyDataMaxSize(extensionData);
	}

	public static HeartbeatExtension GetHeartbeatExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_heartbeat);
		return extensionData == null ? null : ReadHeartbeatExtension(extensionData);
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.KeyShareEntry> GetKeyShareClientHello(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_key_share);
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.KeyShareEntry>(extensionData == null ? null : Org.BouncyCastle.Sharpen.NetCollections.From(ReadKeyShareClientHello(extensionData), (Vector<object>)null));
	}

	public static int GetKeyShareHelloRetryRequest(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_key_share);
		return extensionData == null ? -1 : ReadKeyShareHelloRetryRequest(extensionData);
	}

	public static KeyShareEntry GetKeyShareServerHello(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_key_share);
		return extensionData == null ? null : ReadKeyShareServerHello(extensionData);
	}

	public static short GetMaxFragmentLengthExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_max_fragment_length);
		return extensionData == null ? (short)unchecked((short)(-1)) : ReadMaxFragmentLengthExtension(extensionData);
	}

	public static System.Collections.Generic.IDictionary<global::Org.BouncyCastle.Asn1.DerObjectIdentifier,System.Byte[]> GetOidFiltersExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_oid_filters);
		return Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<global::Org.BouncyCastle.Asn1.DerObjectIdentifier,System.Byte[]>(extensionData == null ? null : Org.BouncyCastle.Sharpen.NetCollections.From(ReadOidFiltersExtension(extensionData), (Hashtable<object, object>)null));
	}

	public static int GetPaddingExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_padding);
		return extensionData == null ? -1 : ReadPaddingExtension(extensionData);
	}

	public static OfferedPsks GetPreSharedKeyClientHello(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_pre_shared_key);
		return extensionData == null ? null : ReadPreSharedKeyClientHello(extensionData);
	}

	public static int GetPreSharedKeyServerHello(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_pre_shared_key);
		return extensionData == null ? -1 : ReadPreSharedKeyServerHello(extensionData);
	}

	public static short[] GetPskKeyExchangeModesExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_psk_key_exchange_modes);
		return extensionData == null ? null : ReadPskKeyExchangeModesExtension(extensionData);
	}

	public static int GetRecordSizeLimitExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_record_size_limit);
		return extensionData == null ? -1 : ReadRecordSizeLimitExtension(extensionData);
	}

	public static short[] GetServerCertificateTypeExtensionClient(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_server_certificate_type);
		return extensionData == null ? null : ReadCertificateTypeExtensionClient(extensionData);
	}

	public static short GetServerCertificateTypeExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_server_certificate_type);
		return extensionData == null ? (short)unchecked((short)(-1)) : ReadCertificateTypeExtensionServer(extensionData);
	}

	/// <remarks>Deprecated. Use version without defaultValue instead</remarks>
	public static short GetServerCertificateTypeExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, short defaultValue) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_server_certificate_type);
		return extensionData == null ? defaultValue : ReadCertificateTypeExtensionServer(extensionData);
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ServerName> GetServerNameExtensionClient(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_server_name);
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ServerName>(extensionData == null ? null : Org.BouncyCastle.Sharpen.NetCollections.From(ReadServerNameExtensionClient(extensionData), (Vector<object>)null));
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> GetSignatureAlgorithmsExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_signature_algorithms);
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(extensionData == null ? null : Org.BouncyCastle.Sharpen.NetCollections.From(ReadSignatureAlgorithmsExtension(extensionData), (Vector<object>)null));
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> GetSignatureAlgorithmsCertExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_signature_algorithms_cert);
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(extensionData == null ? null : Org.BouncyCastle.Sharpen.NetCollections.From(ReadSignatureAlgorithmsCertExtension(extensionData), (Vector<object>)null));
	}

	public static CertificateStatusRequest GetStatusRequestExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_status_request);
		return extensionData == null ? null : ReadStatusRequestExtension(extensionData);
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.CertificateStatusRequestItemV2> GetStatusRequestV2Extension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_status_request_v2);
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.CertificateStatusRequestItemV2>(extensionData == null ? null : Org.BouncyCastle.Sharpen.NetCollections.From(ReadStatusRequestV2Extension(extensionData), (Vector<object>)null));
	}

	public static int[] GetSupportedGroupsExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_supported_groups);
		return extensionData == null ? null : ReadSupportedGroupsExtension(extensionData);
	}

	public static short[] GetSupportedPointFormatsExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_ec_point_formats);
		return extensionData == null ? null : ReadSupportedPointFormatsExtension(extensionData);
	}

	public static ProtocolVersion[] GetSupportedVersionsExtensionClient(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_supported_versions);
		return extensionData == null ? null : ReadSupportedVersionsExtensionClient(extensionData);
	}

	public static ProtocolVersion GetSupportedVersionsExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_supported_versions);
		return extensionData == null ? null : ReadSupportedVersionsExtensionServer(extensionData);
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.TrustedAuthority> GetTrustedCAKeysExtensionClient(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_trusted_ca_keys);
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.TrustedAuthority>(extensionData == null ? null : Org.BouncyCastle.Sharpen.NetCollections.From(ReadTrustedCAKeysExtensionClient(extensionData), (Vector<object>)null));
	}

	public static bool HasClientCertificateUrlExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_client_certificate_url);
		return extensionData == null ? false : ReadClientCertificateUrlExtension(extensionData);
	}

	public static bool HasEarlyDataIndication(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_early_data);
		return extensionData == null ? false : ReadEarlyDataIndication(extensionData);
	}

	public static bool HasEncryptThenMacExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_encrypt_then_mac);
		return extensionData == null ? false : ReadEncryptThenMacExtension(extensionData);
	}

	public static bool HasExtendedMasterSecretExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_extended_master_secret);
		return extensionData == null ? false : ReadExtendedMasterSecretExtension(extensionData);
	}

	public static bool HasServerNameExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_server_name);
		return extensionData == null ? false : ReadServerNameExtensionServer(extensionData);
	}

	public static bool HasPostHandshakeAuthExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_post_handshake_auth);
		return extensionData == null ? false : ReadPostHandshakeAuthExtension(extensionData);
	}

	public static bool HasTruncatedHmacExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_truncated_hmac);
		return extensionData == null ? false : ReadTruncatedHmacExtension(extensionData);
	}

	public static bool HasTrustedCAKeysExtensionServer(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_trusted_ca_keys);
		return extensionData == null ? false : ReadTrustedCAKeysExtensionServer(extensionData);
	}

	/// <param name="protocolNameList">a <c>Vector</c> of <see cref="ProtocolName"/></param>
	public static byte[] CreateAlpnExtensionClient(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ProtocolName> protocolNameList) {
		Vector<object> protocolNameList_ = Org.BouncyCastle.Sharpen.NetCollections.From(protocolNameList, (Vector<object>)null);
		if (protocolNameList_ == null || protocolNameList_.Size() < 1) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		// Placeholder for length
		TlsUtilities.WriteUint16(0, buf);
		for (int i = 0; i < protocolNameList_.Size(); ++i) {
			ProtocolName protocolName = (ProtocolName)protocolNameList_.ElementAt(i);
			protocolName.Encode(buf);
		}
		return PatchOpaque16(buf);
	}

	public static byte[] CreateAlpnExtensionServer(ProtocolName protocolName) {
		Vector<object> protocol_name_list = new Vector<object>();
		protocol_name_list.AddElement(protocolName);
		return CreateAlpnExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ProtocolName>(protocol_name_list));
	}

	public static byte[] CreateCertificateAuthoritiesExtension(System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.X509.X509Name> authorities) {
		Vector<object> authorities_ = Org.BouncyCastle.Sharpen.NetCollections.From(authorities, (Vector<object>)null);
		if (null == authorities_ || authorities_.IsEmpty()) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		// Placeholder for length
		TlsUtilities.WriteUint16(0, buf);
		for (int i = 0; i < authorities_.Size(); ++i) {
			X500Name authority = (X500Name)authorities_.ElementAt(i);
			byte[] derEncoding = authority.GetEncoded(IAsn1Encoding.Der);
			TlsUtilities.WriteOpaque16(derEncoding, buf);
		}
		return PatchOpaque16(buf);
	}

	public static byte[] CreateCertificateTypeExtensionClient(short[] certificateTypes) {
		if (TlsUtilities.IsNullOrEmpty(certificateTypes) || certificateTypes.Length > 255) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return TlsUtilities.EncodeUint8ArrayWithUint8Length(certificateTypes);
	}

	public static byte[] CreateCertificateTypeExtensionServer(short certificateType) {
		return TlsUtilities.EncodeUint8(certificateType);
	}

	public static byte[] CreateClientCertificateUrlExtension() {
		return CreateEmptyExtensionData();
	}

	public static byte[] CreateCompressCertificateExtension(int[] algorithms) {
		if (TlsUtilities.IsNullOrEmpty(algorithms) || algorithms.Length > 127) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return TlsUtilities.EncodeUint16ArrayWithUint8Length(algorithms);
	}

	public static byte[] CreateConnectionIDExtension(byte[] connectionID) {
		if (connectionID == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return TlsUtilities.EncodeOpaque8(connectionID);
	}

	public static byte[] CreateCookieExtension(byte[] cookie) {
		if (TlsUtilities.IsNullOrEmpty(cookie) || cookie.Length >= (1 << 16)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return TlsUtilities.EncodeOpaque16(cookie);
	}

	public static byte[] CreateEarlyDataIndication() {
		return CreateEmptyExtensionData();
	}

	public static byte[] CreateEarlyDataMaxSize(long maxSize) {
		return TlsUtilities.EncodeUint32(maxSize);
	}

	public static byte[] CreateEmptyExtensionData() {
		return TlsUtilities.EmptyBytes;
	}

	public static byte[] CreateEncryptThenMacExtension() {
		return CreateEmptyExtensionData();
	}

	public static byte[] CreateExtendedMasterSecretExtension() {
		return CreateEmptyExtensionData();
	}

	public static byte[] CreateHeartbeatExtension(HeartbeatExtension heartbeatExtension) {
		if (heartbeatExtension == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		heartbeatExtension.Encode(buf);
		return buf.ToByteArray();
	}

	public static byte[] CreateKeyShareClientHello(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.KeyShareEntry> clientShares) {
		Vector<object> clientShares_ = Org.BouncyCastle.Sharpen.NetCollections.From(clientShares, (Vector<object>)null);
		if (clientShares_ == null || clientShares_.IsEmpty()) {
			return TlsUtilities.EncodeUint16(0);
		}
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		// Placeholder for length
		TlsUtilities.WriteUint16(0, buf);
		for (int i = 0; i < clientShares_.Size(); ++i) {
			KeyShareEntry clientShare = (KeyShareEntry)clientShares_.ElementAt(i);
			clientShare.Encode(buf);
		}
		return PatchOpaque16(buf);
	}

	public static byte[] CreateKeyShareHelloRetryRequest(int namedGroup) {
		return TlsUtilities.EncodeUint16(namedGroup);
	}

	public static byte[] CreateKeyShareServerHello(KeyShareEntry serverShare) {
		if (serverShare == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		serverShare.Encode(buf);
		return buf.ToByteArray();
	}

	public static byte[] CreateMaxFragmentLengthExtension(short maxFragmentLength) {
		return TlsUtilities.EncodeUint8(maxFragmentLength);
	}

	public static byte[] CreateOidFiltersExtension(System.Collections.Generic.IDictionary<global::Org.BouncyCastle.Asn1.DerObjectIdentifier,System.Byte[]> filters) {
		Hashtable<object, object> filters_ = Org.BouncyCastle.Sharpen.NetCollections.From(filters, (Hashtable<object, object>)null);
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		// Placeholder for length
		TlsUtilities.WriteUint16(0, buf);
		if (null != filters_) {
			Enumeration<object> keys = filters_.Keys();
			while (keys.HasMoreElements()) {
				DerObjectIdentifier certificateExtensionOID = (DerObjectIdentifier)keys.NextElement();
				byte[] certificateExtensionValues = (byte[])filters_.Get(certificateExtensionOID);
				if (null == certificateExtensionOID || null == certificateExtensionValues) {
					throw new TlsFatalAlert(AlertDescription.internal_error);
				}
				byte[] derEncoding = certificateExtensionOID.GetEncoded(IAsn1Encoding.Der);
				TlsUtilities.WriteOpaque8(derEncoding, buf);
				TlsUtilities.WriteOpaque16(certificateExtensionValues, buf);
			}
		}
		return PatchOpaque16(buf);
	}

	public static byte[] CreatePaddingExtension(int dataLength) {
		TlsUtilities.CheckUint16(dataLength);
		return new byte[dataLength];
	}

	public static byte[] CreatePostHandshakeAuthExtension() {
		return CreateEmptyExtensionData();
	}

	public static byte[] CreatePreSharedKeyClientHello(OfferedPsks offeredPsks) {
		if (offeredPsks == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		offeredPsks.Encode(buf);
		return buf.ToByteArray();
	}

	public static byte[] CreatePreSharedKeyServerHello(int selectedIdentity) {
		return TlsUtilities.EncodeUint16(selectedIdentity);
	}

	public static byte[] CreatePskKeyExchangeModesExtension(short[] modes) {
		if (TlsUtilities.IsNullOrEmpty(modes) || modes.Length > 255) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return TlsUtilities.EncodeUint8ArrayWithUint8Length(modes);
	}

	public static byte[] CreateRecordSizeLimitExtension(int recordSizeLimit) {
		if (recordSizeLimit < 64) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return TlsUtilities.EncodeUint16(recordSizeLimit);
	}

	public static byte[] CreateServerNameExtensionClient(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ServerName> serverNameList) {
		Vector<object> serverNameList_ = Org.BouncyCastle.Sharpen.NetCollections.From(serverNameList, (Vector<object>)null);
		if (serverNameList_ == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		(new ServerNameList(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ServerName>(serverNameList_))).Encode(buf);
		return buf.ToByteArray();
	}

	public static byte[] CreateServerNameExtensionServer() {
		return CreateEmptyExtensionData();
	}

	public static byte[] CreateSignatureAlgorithmsExtension(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> supportedSignatureAlgorithms) {
		Vector<object> supportedSignatureAlgorithms_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithms, (Vector<object>)null);
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		TlsUtilities.EncodeSupportedSignatureAlgorithms(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithms_), buf);
		return buf.ToByteArray();
	}

	public static byte[] CreateSignatureAlgorithmsCertExtension(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> supportedSignatureAlgorithms) {
		Vector<object> supportedSignatureAlgorithms_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithms, (Vector<object>)null);
		return CreateSignatureAlgorithmsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithms_));
	}

	public static byte[] CreateStatusRequestExtension(CertificateStatusRequest statusRequest) {
		if (statusRequest == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		statusRequest.Encode(buf);
		return buf.ToByteArray();
	}

	/// <summary>
	/// The "status_request" extension a server puts on a TLS 1.3 CertificateEntry. RFC 8446
	/// sec. 4.4.2.1: "In TLS 1.3, the server's OCSP information is carried in an extension in the
	/// CertificateEntry containing the associated certificate", and "the body of the "status_request"
	/// extension from the server MUST be a CertificateStatus structure as defined in [RFC6066]" - so
	/// unlike the TLS 1.2 ServerHello echo, which is empty, this one carries the response itself.
	/// </summary>
	/// <param name="certificateStatus">
	/// the status to carry, which must be of type
	///                          <see cref="CertificateStatusType.ocsp"/> - the ocsp_multi form belongs to
	///                          the status_request_v2 extension RFC 8446 deprecated.
	/// </param>
	public static byte[] CreateStatusRequestExtension13(CertificateStatus certificateStatus) {
		if (certificateStatus == null) {
			throw new System.ArgumentException("'certificateStatus' cannot be null");
		}
		if (CertificateStatusType.ocsp != certificateStatus.StatusType) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		certificateStatus.Encode(buf);
		return buf.ToByteArray();
	}

	public static byte[] CreateStatusRequestV2Extension(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.CertificateStatusRequestItemV2> statusRequestV2) {
		Vector<object> statusRequestV2_ = Org.BouncyCastle.Sharpen.NetCollections.From(statusRequestV2, (Vector<object>)null);
		if (statusRequestV2_ == null || statusRequestV2_.IsEmpty()) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		// Placeholder for length
		TlsUtilities.WriteUint16(0, buf);
		for (int i = 0; i < statusRequestV2_.Size(); ++i) {
			CertificateStatusRequestItemV2 entry = (CertificateStatusRequestItemV2)statusRequestV2_.ElementAt(i);
			entry.Encode(buf);
		}
		return PatchOpaque16(buf);
	}

	public static byte[] CreateSupportedGroupsExtension(System.Collections.Generic.IList<System.Int32> namedGroups) {
		Vector<object> namedGroups_ = Org.BouncyCastle.Sharpen.NetCollections.From(namedGroups, (Vector<object>)null);
		if (namedGroups_ == null || namedGroups_.IsEmpty()) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		int count = namedGroups_.Size();
		int[] values = new int[count];
		for (int i = 0; i < count; ++i) {
			values[i] = ((int?)namedGroups_.ElementAt(i)).IntValue();
		}
		return TlsUtilities.EncodeUint16ArrayWithUint16Length(values);
	}

	public static byte[] CreateSupportedGroupsExtension(int[] namedGroups) {
		if (TlsUtilities.IsNullOrEmpty(namedGroups)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return TlsUtilities.EncodeUint16ArrayWithUint16Length(namedGroups);
	}

	public static byte[] CreateSupportedPointFormatsExtension(short[] ecPointFormats) {
		if (ecPointFormats == null || !Arrays.Contains(ecPointFormats, ECPointFormat.uncompressed)) {
			/*
			 * RFC 4492 5.1. If the Supported Point Formats Extension is indeed sent, it MUST
			 * contain the value 0 (uncompressed) as one of the items in the list of point formats.
			 */
			// NOTE: We add it at the start (highest preference)
			ecPointFormats = Arrays.Prepend(ecPointFormats, ECPointFormat.uncompressed);
		}
		return TlsUtilities.EncodeUint8ArrayWithUint8Length(ecPointFormats);
	}

	public static byte[] CreateSupportedVersionsExtensionClient(ProtocolVersion[] versions) {
		if (TlsUtilities.IsNullOrEmpty(versions) || versions.Length > 127) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		int count = versions.Length;
		byte[] data = new byte[1 + count * 2];
		TlsUtilities.WriteUint8(count * 2, data, 0);
		for (int i = 0; i < count; ++i) {
			TlsUtilities.WriteVersion((ProtocolVersion)versions[i], data, 1 + i * 2);
		}
		return data;
	}

	public static byte[] CreateSupportedVersionsExtensionServer(ProtocolVersion selectedVersion) {
		return TlsUtilities.EncodeVersion(selectedVersion);
	}

	public static byte[] CreateTruncatedHmacExtension() {
		return CreateEmptyExtensionData();
	}

	public static byte[] CreateTrustedCAKeysExtensionClient(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.TrustedAuthority> trustedAuthoritiesList) {
		Vector<object> trustedAuthoritiesList_ = Org.BouncyCastle.Sharpen.NetCollections.From(trustedAuthoritiesList, (Vector<object>)null);
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		// Placeholder for length
		TlsUtilities.WriteUint16(0, buf);
		if (trustedAuthoritiesList_ != null) {
			for (int i = 0; i < trustedAuthoritiesList_.Size(); ++i) {
				TrustedAuthority entry = (TrustedAuthority)trustedAuthoritiesList_.ElementAt(i);
				entry.Encode(buf);
			}
		}
		return PatchOpaque16(buf);
	}

	public static byte[] CreateTrustedCAKeysExtensionServer() {
		return CreateEmptyExtensionData();
	}

	private static bool ReadEmptyExtensionData(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		if (extensionData.Length != 0) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		return true;
	}

	/// <returns>a <c>Vector</c> of <see cref="ProtocolName"/></returns>
	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ProtocolName> ReadAlpnExtensionClient(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		int length = TlsUtilities.ReadUint16(buf);
		if (length != (extensionData.Length - 2)) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		Vector<object> protocol_name_list = new Vector<object>();
		while (buf.Available() > 0) {
			ProtocolName protocolName = ProtocolName.Parse(buf);
			protocol_name_list.AddElement(protocolName);
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ProtocolName>(protocol_name_list);
	}

	public static ProtocolName ReadAlpnExtensionServer(byte[] extensionData) {
		Vector<object> protocol_name_list = Org.BouncyCastle.Sharpen.NetCollections.From(ReadAlpnExtensionClient(extensionData), (Vector<object>)null);
		if (protocol_name_list.Size() != 1) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return (ProtocolName)protocol_name_list.ElementAt(0);
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.X509.X509Name> ReadCertificateAuthoritiesExtension(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		if (extensionData.Length < 5) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		int length = TlsUtilities.ReadUint16(buf);
		if (length != (extensionData.Length - 2)) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		Vector<object> authorities = new Vector<object>();
		while (buf.Available() > 0) {
			byte[] derEncoding = TlsUtilities.ReadOpaque16(buf, 1);
			Asn1Object asn1 = TlsUtilities.ReadAsn1Object(derEncoding);
			X500Name ca = X500Name.GetInstance(asn1);
			TlsUtilities.RequireDerEncoding(ca, derEncoding);
			authorities.AddElement(ca);
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.X509.X509Name>(authorities);
	}

	public static short[] ReadCertificateTypeExtensionClient(byte[] extensionData) {
		short[] certificateTypes = TlsUtilities.DecodeUint8ArrayWithUint8Length(extensionData);
		if (certificateTypes.Length < 1) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return certificateTypes;
	}

	public static short ReadCertificateTypeExtensionServer(byte[] extensionData) {
		return TlsUtilities.DecodeUint8(extensionData);
	}

	public static bool ReadClientCertificateUrlExtension(byte[] extensionData) {
		return ReadEmptyExtensionData(extensionData);
	}

	public static int[] ReadCompressCertificateExtension(byte[] extensionData) {
		int[] algorithms = TlsUtilities.DecodeUint16ArrayWithUint8Length(extensionData);
		if (algorithms.Length < 1) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return algorithms;
	}

	public static byte[] ReadConnectionIDExtension(byte[] extensionData) {
		return TlsUtilities.DecodeOpaque8(extensionData);
	}

	public static byte[] ReadCookieExtension(byte[] extensionData) {
		return TlsUtilities.DecodeOpaque16(extensionData, 1);
	}

	public static bool ReadEarlyDataIndication(byte[] extensionData) {
		return ReadEmptyExtensionData(extensionData);
	}

	public static long ReadEarlyDataMaxSize(byte[] extensionData) {
		return TlsUtilities.DecodeUint32(extensionData);
	}

	public static bool ReadEncryptThenMacExtension(byte[] extensionData) {
		return ReadEmptyExtensionData(extensionData);
	}

	public static bool ReadExtendedMasterSecretExtension(byte[] extensionData) {
		return ReadEmptyExtensionData(extensionData);
	}

	public static HeartbeatExtension ReadHeartbeatExtension(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		HeartbeatExtension heartbeatExtension = HeartbeatExtension.Parse(buf);
		TlsProtocol.AssertEmpty(buf);
		return heartbeatExtension;
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.KeyShareEntry> ReadKeyShareClientHello(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		/*
		 * TODO[tls13] Clients MUST NOT offer multiple KeyShareEntry values for the same group.
		 * Clients MUST NOT offer any KeyShareEntry values for groups not listed in the client's
		 * "supported_groups" extension. Servers MAY check for violations of these rules and abort
		 * the handshake with an "illegal_parameter" alert if one is violated.
		 */
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		int length = TlsUtilities.ReadUint16(buf);
		if (length != (extensionData.Length - 2)) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		Vector<object> clientShares = new Vector<object>();
		while (buf.Available() > 0) {
			KeyShareEntry clientShare = KeyShareEntry.Parse(buf);
			clientShares.AddElement(clientShare);
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.KeyShareEntry>(clientShares);
	}

	public static int ReadKeyShareHelloRetryRequest(byte[] extensionData) {
		return TlsUtilities.DecodeUint16(extensionData);
	}

	public static KeyShareEntry ReadKeyShareServerHello(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		KeyShareEntry serverShare = KeyShareEntry.Parse(buf);
		TlsProtocol.AssertEmpty(buf);
		return serverShare;
	}

	public static short ReadMaxFragmentLengthExtension(byte[] extensionData) {
		return TlsUtilities.DecodeUint8(extensionData);
	}

	public static System.Collections.Generic.IDictionary<global::Org.BouncyCastle.Asn1.DerObjectIdentifier,System.Byte[]> ReadOidFiltersExtension(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		if (extensionData.Length < 2) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		int length = TlsUtilities.ReadUint16(buf);
		if (length != (extensionData.Length - 2)) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		Hashtable<object, object> filters = new Hashtable<object, object>();
		while (buf.Available() > 0) {
			byte[] derEncoding = TlsUtilities.ReadOpaque8(buf, 1);
			Asn1Object asn1 = TlsUtilities.ReadAsn1Object(derEncoding);
			DerObjectIdentifier certificateExtensionOID = DerObjectIdentifier.GetInstance(asn1);
			TlsUtilities.RequireDerEncoding(certificateExtensionOID, derEncoding);
			if (filters.ContainsKey(certificateExtensionOID)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
			byte[] certificateExtensionValues = TlsUtilities.ReadOpaque16(buf);
			filters.Put(certificateExtensionOID, certificateExtensionValues);
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<global::Org.BouncyCastle.Asn1.DerObjectIdentifier,System.Byte[]>(filters);
	}

	public static int ReadPaddingExtension(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		int diff = 0;
		for (int i = 0; i < extensionData.Length; ++i) {
			diff |= (sbyte)extensionData[i];
		}
		if (diff != 0) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		return extensionData.Length;
	}

	public static bool ReadPostHandshakeAuthExtension(byte[] extensionData) {
		return ReadEmptyExtensionData(extensionData);
	}

	public static OfferedPsks ReadPreSharedKeyClientHello(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		OfferedPsks offeredPsks = OfferedPsks.Parse(buf);
		TlsProtocol.AssertEmpty(buf);
		return offeredPsks;
	}

	public static int ReadPreSharedKeyServerHello(byte[] extensionData) {
		return TlsUtilities.DecodeUint16(extensionData);
	}

	public static short[] ReadPskKeyExchangeModesExtension(byte[] extensionData) {
		short[] modes = TlsUtilities.DecodeUint8ArrayWithUint8Length(extensionData);
		if (modes.Length < 1) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return modes;
	}

	public static int ReadRecordSizeLimitExtension(byte[] extensionData) {
		int recordSizeLimit = TlsUtilities.DecodeUint16(extensionData);
		if (recordSizeLimit < 64) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		return recordSizeLimit;
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ServerName> ReadServerNameExtensionClient(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		ServerNameList serverNameList = ServerNameList.Parse(buf);
		TlsProtocol.AssertEmpty(buf);
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ServerName>(serverNameList.GetServerNameList());
	}

	public static bool ReadServerNameExtensionServer(byte[] extensionData) {
		return ReadEmptyExtensionData(extensionData);
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> ReadSignatureAlgorithmsExtension(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		Vector<object> supported_signature_algorithms = Org.BouncyCastle.Sharpen.NetCollections.From(TlsUtilities.ParseSupportedSignatureAlgorithms(buf), (Vector<object>)null);
		TlsProtocol.AssertEmpty(buf);
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supported_signature_algorithms);
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> ReadSignatureAlgorithmsCertExtension(byte[] extensionData) {
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(Org.BouncyCastle.Sharpen.NetCollections.From(ReadSignatureAlgorithmsExtension(extensionData), (Vector<object>)null));
	}

	public static CertificateStatusRequest ReadStatusRequestExtension(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		CertificateStatusRequest statusRequest = CertificateStatusRequest.Parse(buf);
		TlsProtocol.AssertEmpty(buf);
		return statusRequest;
	}

	/// <summary>
	/// The counterpart of <see cref="TlsExtensionsUtilities.CreateStatusRequestExtension13"/>: the
	/// CertificateStatus a server put on a TLS 1.3 CertificateEntry.
	/// </summary>
	/// <remarks>
	/// RFC 8446 sec. 4.4.2.1 admits only the <see cref="CertificateStatusType.ocsp"/> form here, so
	/// anything else - like the ocsp_multi of the deprecated status_request_v2 - is a decode_error
	/// rather than something to pass on.
	/// </remarks>
	public static CertificateStatus ReadStatusRequestExtension13(ITlsContext context, byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		CertificateStatus certificateStatus = CertificateStatus.Parse(context, buf);
		TlsProtocol.AssertEmpty(buf);
		if (CertificateStatusType.ocsp != certificateStatus.StatusType) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return certificateStatus;
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.CertificateStatusRequestItemV2> ReadStatusRequestV2Extension(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		if (extensionData.Length < 3) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		int length = TlsUtilities.ReadUint16(buf);
		if (length != (extensionData.Length - 2)) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		Vector<object> statusRequestV2 = new Vector<object>();
		while (buf.Available() > 0) {
			CertificateStatusRequestItemV2 entry = CertificateStatusRequestItemV2.Parse(buf);
			statusRequestV2.Add(entry);
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.CertificateStatusRequestItemV2>(statusRequestV2);
	}

	public static int[] ReadSupportedGroupsExtension(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		int length = TlsUtilities.ReadUint16(buf);
		if (length < 2 || (length & 1) != 0) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		int[] namedGroups = TlsUtilities.ReadUint16Array(length / 2, buf);
		TlsProtocol.AssertEmpty(buf);
		return namedGroups;
	}

	public static short[] ReadSupportedPointFormatsExtension(byte[] extensionData) {
		short[] ecPointFormats = TlsUtilities.DecodeUint8ArrayWithUint8Length(extensionData);
		if (!Arrays.Contains(ecPointFormats, ECPointFormat.uncompressed)) {
			/*
			 * RFC 4492 5.1. If the Supported Point Formats Extension is indeed sent, it MUST
			 * contain the value 0 (uncompressed) as one of the items in the list of point formats.
			 */
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		return ecPointFormats;
	}

	public static ProtocolVersion[] ReadSupportedVersionsExtensionClient(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		if (extensionData.Length < 3 || extensionData.Length > 255 || (extensionData.Length & 1) == 0) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		int length = TlsUtilities.ReadUint8(extensionData, 0);
		if (length != (extensionData.Length - 1)) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		int count = length / 2;
		ProtocolVersion[] versions = new ProtocolVersion[count];
		for (int i = 0; i < count; ++i) {
			versions[i] = TlsUtilities.ReadVersion(extensionData, 1 + i * 2);
		}
		return versions;
	}

	public static ProtocolVersion ReadSupportedVersionsExtensionServer(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		if (extensionData.Length != 2) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return TlsUtilities.ReadVersion(extensionData, 0);
	}

	public static bool ReadTruncatedHmacExtension(byte[] extensionData) {
		return ReadEmptyExtensionData(extensionData);
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.TrustedAuthority> ReadTrustedCAKeysExtensionClient(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		if (extensionData.Length < 2) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		int length = TlsUtilities.ReadUint16(buf);
		if (length != (extensionData.Length - 2)) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		Vector<object> trusted_authorities_list = new Vector<object>();
		while (buf.Available() > 0) {
			TrustedAuthority entry = TrustedAuthority.Parse(buf);
			trusted_authorities_list.AddElement(entry);
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.TrustedAuthority>(trusted_authorities_list);
	}

	public static bool ReadTrustedCAKeysExtensionServer(byte[] extensionData) {
		return ReadEmptyExtensionData(extensionData);
	}

	private static byte[] PatchOpaque16(ByteArrayOutputStream buf) {
		int length = buf.Size() - 2;
		TlsUtilities.CheckUint16(length);
		byte[] extensionData = buf.ToByteArray();
		TlsUtilities.WriteUint16(length, extensionData, 0);
		return extensionData;
	}
}
