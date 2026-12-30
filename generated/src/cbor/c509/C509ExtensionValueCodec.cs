namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Null = Org.BouncyCastle.Asn1.Asn1Null;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using AuthorityKeyIdentifier = Org.BouncyCastle.Asn1.X509.AuthorityKeyIdentifier;
using BasicConstraints = Org.BouncyCastle.Asn1.X509.BasicConstraints;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CborDecoder = Org.BouncyCastle.Cbor.CborDecoder;
using CborEncoder = Org.BouncyCastle.Cbor.CborEncoder;
using CborType = Org.BouncyCastle.Cbor.CborType;
using CrlDistPoint = Org.BouncyCastle.Asn1.X509.CrlDistPoint;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerBoolean = Org.BouncyCastle.Asn1.DerBoolean;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;
using DisplayText = Org.BouncyCastle.Asn1.X509.DisplayText;
using DistributionPoint = Org.BouncyCastle.Asn1.X509.DistributionPoint;
using DistributionPointName = Org.BouncyCastle.Asn1.X509.DistributionPointName;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;
using GeneralNames = Org.BouncyCastle.Asn1.X509.GeneralNames;
using GeneralSubtree = Org.BouncyCastle.Asn1.X509.GeneralSubtree;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using KeyPurposeID = Org.BouncyCastle.Asn1.X509.KeyPurposeID;
using Longs = Org.BouncyCastle.Utilities.Longs;
using NameConstraints = Org.BouncyCastle.Asn1.X509.NameConstraints;
using OtherName = Org.BouncyCastle.Asn1.X509.OtherName;
using PolicyConstraints = Org.BouncyCastle.Asn1.X509.PolicyConstraints;
using PolicyInformation = Org.BouncyCastle.Asn1.X509.PolicyInformation;
using PolicyQualifierID = Org.BouncyCastle.Asn1.X509.PolicyQualifierID;
using PolicyQualifierInfo = Org.BouncyCastle.Asn1.X509.PolicyQualifierInfo;
using ReasonFlags = Org.BouncyCastle.Asn1.X509.ReasonFlags;
using UserNotice = Org.BouncyCastle.Asn1.X509.UserNotice;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;
using X509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.X509ObjectIdentifiers;

/*
 * The CBOR encodings of the registered extension values, Section 3.3 of
 * draft-ietf-cose-cbor-encoded-cert-21.
 * <p>
 * The two directions have deliberately different failure behaviour. Encoding
 * (DER to CBOR) returns null whenever the specific encoding cannot faithfully
 * represent the DER value - the caller then falls back to the generic
 * (extensionID: ~oid, extensionValue: bytes) form, which can carry anything.
 * Decoding (CBOR to DER) throws an IOException on anything malformed, since there
 * is nothing to fall back to.
 */
internal partial class C509ExtensionValueCodec {
	/*
	 * C509 General Names Registry, Section 8.13.
	 */
	internal const int GN_OTHER_NAME_MAC_ADDRESS = -3;

	internal const int GN_OTHER_NAME_SMTP_UTF8_MAILBOX = -2;

	internal const int GN_OTHER_NAME_HARDWARE_MODULE_NAME = -1;

	internal const int GN_OTHER_NAME = 0;

	internal const int GN_RFC822_NAME = 1;

	internal const int GN_DNS_NAME = 2;

	internal const int GN_DIRECTORY_NAME = 4;

	internal const int GN_URI = 6;

	internal const int GN_IP_ADDRESS = 7;

	internal const int GN_REGISTERED_ID = 8;

	private static readonly DerObjectIdentifier id_on;

	private static readonly DerObjectIdentifier id_on_hardwareModuleName;

	private static readonly DerObjectIdentifier id_on_SmtpUTF8Mailbox;

	private static readonly DerObjectIdentifier id_on_MACAddress;

	/*
	 * C509 Extended Key Usages Registry, Section 8.12; C509 Certificate Policies
	 * Registry, Section 8.9; C509 Policies Qualifiers Registry, Section 8.10; C509
	 * Information Access Registry, Section 8.11.
	 */
	private static readonly Map<long?, DerObjectIdentifier> ekuCodeToOid;

	private static readonly Map<DerObjectIdentifier, long?> ekuOidToCode;

	private static readonly Map<long?, DerObjectIdentifier> policyCodeToOid;

	private static readonly Map<DerObjectIdentifier, long?> policyOidToCode;

	private static readonly Map<long?, DerObjectIdentifier> accessCodeToOid;

	private static readonly Map<DerObjectIdentifier, long?> accessOidToCode;

	private static readonly DerObjectIdentifier id_qt_cps;

	private static readonly DerObjectIdentifier id_qt_unotice;

	private static void RegisterTable(Map<long?, DerObjectIdentifier> byCode, Map<DerObjectIdentifier, long?> byOid, long code, DerObjectIdentifier oid) {
		long? boxed = Longs.ValueOf(code);
		if (byCode.Put(boxed, oid) != null || byOid.Put(oid, boxed) != null) {
			throw new System.InvalidOperationException("duplicate registry entry: " + code);
		}
	}

	private static void RegisterTable(Map<long?, DerObjectIdentifier> byCode, Map<DerObjectIdentifier, long?> byOid, long code, string oid) {
		RegisterTable(byCode, byOid, code, new DerObjectIdentifier(oid));
	}

	/*
	 * Encode a DER extension value in the specific CBOR encoding registered for the
	 * extension, returning the encoded CBOR item, or null when the value cannot be
	 * faithfully represented (the caller then uses the generic ~oid form).
	 */
	internal static byte[] EncodeValue(bool nativeForm, int extensionType, byte[] extnValue) {
		try {
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			CborEncoder @out = new CborEncoder(bOut);
			if (!EncodeValue(nativeForm, extensionType, extnValue, @out)) {
				return null;
			}
			return bOut.ToByteArray();
		}
		catch (System.IO.IOException e) {
			return null;
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			// BC ASN.1 getInstance methods signal unexpected shapes with unchecked
			// exceptions; any such value simply has no specific encoding.
			return null;
		}
	}

	private static bool EncodeValue(bool nativeForm, int extensionType, byte[] extnValue, CborEncoder @out) {
		switch (extensionType) {
		case C509ExtensionType.SUBJECT_KEY_IDENTIFIER:
			{
				Asn1OctetString keyId = Asn1OctetString.GetInstance(Asn1Object.FromByteArray(extnValue));
				@out.WriteByteString(keyId.GetOctets());
				return true;
			}
		case C509ExtensionType.KEY_USAGE:
			{
				DerBitString bits = DerBitString.GetInstance(Asn1Object.FromByteArray(extnValue));
				@out.WriteUnsignedInteger(NamedBitsToUint(bits));
				return true;
			}
		case C509ExtensionType.SUBJECT_ALT_NAME:
		case C509ExtensionType.ISSUER_ALT_NAME:
			{
				GeneralNames names = GeneralNames.GetInstance(Asn1Object.FromByteArray(extnValue));
				GeneralName[] gns = names.GetNames();
				if (gns.Length == 1 && gns[0].TagNo == GeneralName.DnsName) {
					@out.WriteTextString(Asn1ia5String.GetInstance(gns[0].Name).GetString());
					return true;
				}
				@out.WriteArrayHeader(2 * gns.Length);
				for (int i = 0; i != gns.Length; i++) {
					if (!EncodeGeneralName(nativeForm, @out, gns[i], false)) {
						return false;
					}
				}
				return true;
			}
		case C509ExtensionType.BASIC_CONSTRAINTS:
			{
				BasicConstraints bc = BasicConstraints.GetInstance(Asn1Object.FromByteArray(extnValue));
				if (!bc.IsCA()) {
					// a pathLenConstraint on a non-CA certificate cannot be represented
					if (bc.PathLenConstraint != null) {
						return false;
					}
					@out.WriteInteger(-2);
				}
				else if (bc.PathLenConstraint == null) {
					@out.WriteInteger(-1);
				}
				else {
					BigInteger pathLen = bc.PathLenConstraint;
					if (pathLen.Signum() < 0 || pathLen.BitLength() > 64) {
						return false;
					}
					@out.WriteInteger(pathLen);
				}
				return true;
			}
		case C509ExtensionType.CRL_DISTRIBUTION_POINTS:
		case C509ExtensionType.FRESHEST_CRL:
			return EncodeDistributionPoints(nativeForm, @out, extnValue);
		case C509ExtensionType.CERTIFICATE_POLICIES:
			return EncodeCertificatePolicies(nativeForm, @out, extnValue);
		case C509ExtensionType.AUTHORITY_KEY_IDENTIFIER:
			{
				AuthorityKeyIdentifier aki = AuthorityKeyIdentifier.GetInstance(Asn1Object.FromByteArray(extnValue));
				byte[] keyId = Org.BouncyCastle.Sharpen.NetTypes.ToBytes(aki.KeyIdentifier);
				GeneralNames issuer = aki.AuthorityCertIssuer;
				BigInteger serial = aki.AuthorityCertSerialNumber;
				if (keyId != null && issuer == null && serial == null) {
					@out.WriteByteString(keyId);
					return true;
				}
				if (keyId == null || issuer == null || serial == null) {
					return false;
				}
				GeneralName[] gns = issuer.GetNames();
				@out.WriteArrayHeader(3);
				@out.WriteByteString(keyId);
				@out.WriteArrayHeader(2 * gns.Length);
				for (int i = 0; i != gns.Length; i++) {
					if (!EncodeGeneralName(nativeForm, @out, gns[i], false)) {
						return false;
					}
				}
				if (serial.Signum() <= 0) {
					return false;
				}
				@out.WriteByteString(BigIntegers.AsUnsignedByteArray(serial));
				return true;
			}
		case C509ExtensionType.EXTENDED_KEY_USAGE:
			{
				Asn1Sequence seq = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(extnValue));
				int count = seq.Count;
				if (count == 0) {
					return false;
				}
				if (count > 1) {
					@out.WriteArrayHeader(count);
				}
				for (int i = 0; i != count; i++) {
					DerObjectIdentifier purpose = DerObjectIdentifier.GetInstance(seq.GetObjectAt(i));
					long? code = CodeFor(nativeForm, ekuOidToCode, ekuCodeToOid, C509UnregisteredCodes.EXTENDED_KEY_USAGE, purpose);
					if (code != null) {
						@out.WriteInteger(code.LongValue());
					}
					else {
						@out.WriteByteString(C509Oids.ToContents(purpose));
					}
				}
				return true;
			}
		case C509ExtensionType.AUTHORITY_INFO_ACCESS:
		case C509ExtensionType.SUBJECT_INFO_ACCESS:
			{
				Asn1Sequence seq = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(extnValue));
				int count = seq.Count;
				if (count == 0) {
					return false;
				}
				@out.WriteArrayHeader(2 * count);
				for (int i = 0; i != count; i++) {
					Asn1Sequence ad = Asn1Sequence.GetInstance(seq.GetObjectAt(i));
					if (ad.Count != 2) {
						return false;
					}
					DerObjectIdentifier method = DerObjectIdentifier.GetInstance(ad.GetObjectAt(0));
					GeneralName location = GeneralName.GetInstance(ad.GetObjectAt(1));
					if (location.TagNo != GeneralName.UniformResourceIdentifier) {
						return false;
					}
					long? code = accessOidToCode.Get(method);
					if (code != null) {
						@out.WriteInteger(code.LongValue());
					}
					else {
						@out.WriteByteString(C509Oids.ToContents(method));
					}
					@out.WriteTextString(Asn1ia5String.GetInstance(location.Name).GetString());
				}
				return true;
			}
		case C509ExtensionType.NAME_CONSTRAINTS:
			return EncodeNameConstraints(nativeForm, @out, extnValue);
		case C509ExtensionType.POLICY_MAPPINGS:
			{
				Asn1Sequence seq = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(extnValue));
				int count = seq.Count;
				if (count == 0) {
					return false;
				}
				@out.WriteArrayHeader(2 * count);
				for (int i = 0; i != count; i++) {
					Asn1Sequence mapping = Asn1Sequence.GetInstance(seq.GetObjectAt(i));
					if (mapping.Count != 2) {
						return false;
					}
					WritePolicyId(nativeForm, @out, DerObjectIdentifier.GetInstance(mapping.GetObjectAt(0)));
					WritePolicyId(nativeForm, @out, DerObjectIdentifier.GetInstance(mapping.GetObjectAt(1)));
				}
				return true;
			}
		case C509ExtensionType.POLICY_CONSTRAINTS:
			{
				PolicyConstraints constraints = PolicyConstraints.GetInstance(Asn1Object.FromByteArray(extnValue));
				@out.WriteArrayHeader(2);
				WriteUintOrNull(@out, constraints.GetRequireExplicitPolicyMapping());
				WriteUintOrNull(@out, constraints.GetInhibitPolicyMapping());
				return true;
			}
		case C509ExtensionType.INHIBIT_ANY_POLICY:
			{
				BigInteger skip = DerInteger.GetInstance(Asn1Object.FromByteArray(extnValue)).Value;
				if (skip.Signum() < 0 || skip.BitLength() > 64) {
					return false;
				}
				@out.WriteInteger(skip);
				return true;
			}
		case C509ExtensionType.IP_ADDR_BLOCKS:
		case C509ExtensionType.IP_ADDR_BLOCKS_V2:
			return EncodeIPAddrBlocks(@out, extnValue);
		case C509ExtensionType.AS_IDENTIFIERS:
		case C509ExtensionType.AS_IDENTIFIERS_V2:
			return EncodeASIdentifiers(@out, extnValue);
		case C509ExtensionType.OCSP_NO_CHECK:
			{
				if (!(Asn1Object.FromByteArray(extnValue) is Asn1Null)) {
					return false;
				}
				@out.WriteNull();
				return true;
			}
		case C509ExtensionType.TLS_FEATURES:
			{
				Asn1Sequence seq = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(extnValue));
				@out.WriteArrayHeader(seq.Count);
				for (int i = 0; i != seq.Count; i++) {
					BigInteger feature = DerInteger.GetInstance(seq.GetObjectAt(i)).Value;
					// a feature is a TLS extension type (RFC 7633), which is 16 bits, so the range
					// of a long is ample here; decodeValue reads the same range
					if (feature.Signum() < 0 || feature.BitLength() > 63) {
						return false;
					}
					@out.WriteUnsignedInteger(feature.LongValue());
				}
				return true;
			}
		default:
			return false;
		}
	}

	/*
	 * Decode the specific CBOR encoding of a registered extension value back to the
	 * DER encoding of the extension value.
	 */
	internal static byte[] DecodeValue(bool nativeForm, int extensionType, CborDecoder @in) {
		switch (extensionType) {
		case C509ExtensionType.SUBJECT_KEY_IDENTIFIER:
			return DerEncode(new DerOctetString(@in.ReadByteString()));
		case C509ExtensionType.KEY_USAGE:
			return DerEncode(UintToNamedBits(@in.ReadUnsignedInteger()));
		case C509ExtensionType.SUBJECT_ALT_NAME:
		case C509ExtensionType.ISSUER_ALT_NAME:
			{
				if (@in.PeekMajorType() == CborType.TEXT_STRING) {
					return DerEncode(new GeneralNames(new GeneralName(GeneralName.DnsName, @in.ReadTextString())));
				}
				return DerEncode(DecodeGeneralNames(nativeForm, @in, false));
			}
		case C509ExtensionType.BASIC_CONSTRAINTS:
			{
				BigInteger value = @in.ReadBigInteger();
				if (value.Signum() >= 0) {
					return DerEncode(new BasicConstraints(DerBoolean.True, new DerInteger(value)));
				}
				if (value.Equals(BigInteger.ValueOf(-1))) {
					return DerEncode(new BasicConstraints(true));
				}
				if (value.Equals(BigInteger.ValueOf(-2))) {
					return DerEncode(new BasicConstraints(false));
				}
				throw new System.IO.IOException("malformed C509 BasicConstraints value: " + value);
			}
		case C509ExtensionType.CRL_DISTRIBUTION_POINTS:
		case C509ExtensionType.FRESHEST_CRL:
			return DecodeDistributionPoints(nativeForm, @in);
		case C509ExtensionType.CERTIFICATE_POLICIES:
			return DecodeCertificatePolicies(nativeForm, @in);
		case C509ExtensionType.AUTHORITY_KEY_IDENTIFIER:
			{
				if (@in.PeekMajorType() == CborType.BYTE_STRING) {
					return DerEncode(new AuthorityKeyIdentifier(@in.ReadByteString()));
				}
				int count = @in.ReadArrayHeader();
				if (count != 3) {
					throw new System.IO.IOException("malformed C509 AuthorityKeyIdentifier");
				}
				byte[] keyId = @in.ReadByteString();
				GeneralNames issuer = DecodeGeneralNames(nativeForm, @in, false);
				BigInteger serial = ReadBiguint(@in);
				return DerEncode(new AuthorityKeyIdentifier(keyId, issuer, serial));
			}
		case C509ExtensionType.EXTENDED_KEY_USAGE:
			{
				Asn1EncodableVector purposes = new Asn1EncodableVector();
				if (@in.PeekMajorType() == CborType.ARRAY) {
					int count = @in.ReadArrayHeader();
					if (count < 2) {
						throw new System.IO.IOException("C509 ExtKeyUsageSyntax array must hold at least 2 purposes");
					}
					for (int i = 0; i != count; i++) {
						purposes.Add(ReadEKUPurpose(nativeForm, @in));
					}
				}
				else {
					purposes.Add(ReadEKUPurpose(nativeForm, @in));
				}
				return DerEncode(new DerSequence(purposes));
			}
		case C509ExtensionType.AUTHORITY_INFO_ACCESS:
		case C509ExtensionType.SUBJECT_INFO_ACCESS:
			{
				int count = @in.ReadArrayHeader();
				if (count < 2 || (count & 1) != 0) {
					throw new System.IO.IOException("malformed C509 information access value");
				}
				Asn1EncodableVector descriptions = new Asn1EncodableVector();
				for (int i = 0; i != count; i += 2) {
					DerObjectIdentifier method;
					if (@in.PeekMajorType() == CborType.BYTE_STRING) {
						method = C509Oids.FromContents(@in.ReadByteString());
					}
					else {
						int code = @in.ReadInt();
						method = accessCodeToOid.Get(Longs.ValueOf(code));
						if (method == null) {
							throw new System.IO.IOException("unknown C509 information access value: " + code);
						}
					}
					GeneralName uri = new GeneralName(GeneralName.UniformResourceIdentifier, @in.ReadTextString());
					descriptions.Add(new DerSequence(new Asn1Encodable[] { method, uri }));
				}
				return DerEncode(new DerSequence(descriptions));
			}
		case C509ExtensionType.NAME_CONSTRAINTS:
			return DecodeNameConstraints(nativeForm, @in);
		case C509ExtensionType.POLICY_MAPPINGS:
			{
				int count = @in.ReadArrayHeader();
				if (count < 2 || (count & 1) != 0) {
					throw new System.IO.IOException("malformed C509 PolicyMappings value");
				}
				Asn1EncodableVector mappings = new Asn1EncodableVector();
				for (int i = 0; i != count; i += 2) {
					DerObjectIdentifier issuerPolicy = ReadPolicyId(nativeForm, @in);
					DerObjectIdentifier subjectPolicy = ReadPolicyId(nativeForm, @in);
					mappings.Add(new DerSequence(new Asn1Encodable[] { issuerPolicy, subjectPolicy }));
				}
				return DerEncode(new DerSequence(mappings));
			}
		case C509ExtensionType.POLICY_CONSTRAINTS:
			{
				int count = @in.ReadArrayHeader();
				if (count != 2) {
					throw new System.IO.IOException("malformed C509 PolicyConstraints value");
				}
				BigInteger require = ReadUintOrNull(@in);
				BigInteger inhibit = ReadUintOrNull(@in);
				return DerEncode(new PolicyConstraints(require, inhibit));
			}
		case C509ExtensionType.INHIBIT_ANY_POLICY:
			return DerEncode(new DerInteger(@in.ReadUnsignedBigInteger()));
		case C509ExtensionType.IP_ADDR_BLOCKS:
		case C509ExtensionType.IP_ADDR_BLOCKS_V2:
			return DecodeIPAddrBlocks(@in);
		case C509ExtensionType.AS_IDENTIFIERS:
		case C509ExtensionType.AS_IDENTIFIERS_V2:
			return DecodeASIdentifiers(@in);
		case C509ExtensionType.OCSP_NO_CHECK:
			{
				@in.ReadNull();
				return DerEncode(DerNull.Instance);
			}
		case C509ExtensionType.TLS_FEATURES:
			{
				int count = @in.ReadArrayHeader();
				Asn1EncodableVector features = new Asn1EncodableVector();
				for (int i = 0; i != count; i++) {
					// a feature is a TLS extension type (RFC 7633), which is 16 bits, so the range
					// of a long is ample here; encodeValue writes the same range
					features.Add(new DerInteger(@in.ReadUnsignedInteger()));
				}
				return DerEncode(new DerSequence(features));
			}
		default:
			throw new System.IO.IOException("unknown C509 extension value: " + extensionType);
		}
	}

	/*
	 * KeyUsage / ReasonFlags: the BIT STRING is interpreted as an unsigned integer
	 * where ASN.1 named bit i (counting from the most significant bit of the first
	 * octet) maps to integer bit i (Sections 3.3 and 3.3.1: digitalSignature (0) ->
	 * 2^0, keyAgreement (4) -> 2^4).
	 */
	private static long NamedBitsToUint(DerBitString bits) {
		byte[] bytes = bits.GetBytes();
		int padBits = bits.PadBits;
		int bitCount = bytes.Length * 8 - padBits;
		if (bitCount > 63) {
			throw new System.IO.IOException("BIT STRING too long for C509 uint encoding");
		}
		long value = 0;
		for (int i = 0; i != bitCount; i++) {
			if (((sbyte)bytes[i / 8] & (0x80 >>> (i % 8))) != 0) {
				value |= 1L << i;
			}
		}
		return value;
	}

	private static DerBitString UintToNamedBits(long value) {
		if (value == 0) {
			return new DerBitString(new byte[0], 0);
		}
		int highest = 63;
		while ((value & (1L << highest)) == 0) {
			highest--;
		}
		int byteCount = highest / 8 + 1;
		byte[] bytes = new byte[byteCount];
		for (int i = 0; i <= highest; i++) {
			if ((value & (1L << i)) != 0) {
				bytes[i / 8] |= (byte)(0x80 >>> (i % 8));
			}
		}
		int padBits = byteCount * 8 - (highest + 1);
		return new DerBitString(bytes, padBits);
	}

	/*
	 * General names (Sections 3.3 and 8.13).
	 */
	internal static bool EncodeGeneralName(bool nativeForm, CborEncoder @out, GeneralName name, bool constraintContext) {
		switch (name.TagNo) {
		case GeneralName.OtherName:
			{
				OtherName other = OtherName.GetInstance(name.Name);
				DerObjectIdentifier typeId = other.TypeID;
				if (id_on_hardwareModuleName.Equals(typeId)) {
					Asn1Sequence hw = Asn1Sequence.GetInstance(other.Value);
					if (hw.Count != 2) {
						return false;
					}
					@out.WriteInteger(GN_OTHER_NAME_HARDWARE_MODULE_NAME);
					@out.WriteArrayHeader(2);
					@out.WriteByteString(C509Oids.ToContents(DerObjectIdentifier.GetInstance(hw.GetObjectAt(0))));
					@out.WriteByteString(Asn1OctetString.GetInstance(hw.GetObjectAt(1)).GetOctets());
					return true;
				}
				if (id_on_SmtpUTF8Mailbox.Equals(typeId)) {
					@out.WriteInteger(GN_OTHER_NAME_SMTP_UTF8_MAILBOX);
					@out.WriteTextString(Asn1utf8String.GetInstance(other.Value).GetString());
					return true;
				}
				if (id_on_MACAddress.Equals(typeId)) {
					byte[] mac = Asn1OctetString.GetInstance(other.Value).GetOctets();
					if (mac.Length != 6 && mac.Length != 8) {
						return false;
					}
					@out.WriteInteger(GN_OTHER_NAME_MAC_ADDRESS);
					@out.WriteByteString(mac);
					return true;
				}
				@out.WriteInteger(GN_OTHER_NAME);
				@out.WriteArrayHeader(2);
				@out.WriteByteString(C509Oids.ToContents(typeId));
				@out.WriteByteString(other.Value.ToAsn1Object().GetEncoded(IAsn1Encoding.DER));
				return true;
			}
		case GeneralName.Rfc822Name:
			@out.WriteInteger(GN_RFC822_NAME);
			@out.WriteTextString(Asn1ia5String.GetInstance(name.Name).GetString());
			return true;
		case GeneralName.DnsName:
			@out.WriteInteger(GN_DNS_NAME);
			@out.WriteTextString(Asn1ia5String.GetInstance(name.Name).GetString());
			return true;
		case GeneralName.DirectoryName:
			{
				C509Name dirName;
				try {
					dirName = C509Name.FromX500Name(nativeForm, X500Name.GetInstance(name.Name));
				}
				catch (System.ArgumentException e) {
					return false;
				}
				@out.WriteInteger(GN_DIRECTORY_NAME);
				dirName.EncodeTo(@out);
				return true;
			}
		case GeneralName.UniformResourceIdentifier:
			@out.WriteInteger(GN_URI);
			@out.WriteTextString(Asn1ia5String.GetInstance(name.Name).GetString());
			return true;
		case GeneralName.IPAddress:
			{
				byte[] octets = Asn1OctetString.GetInstance(name.Name).GetOctets();
				if (constraintContext) {
					byte[] prefixForm = MaskToPrefixLength(octets);
					if (prefixForm == null) {
						return false;
					}
					octets = prefixForm;
				}
				@out.WriteInteger(GN_IP_ADDRESS);
				@out.WriteByteString(octets);
				return true;
			}
		case GeneralName.RegisteredID:
			@out.WriteInteger(GN_REGISTERED_ID);
			@out.WriteByteString(C509Oids.ToContents(DerObjectIdentifier.GetInstance(name.Name)));
			return true;
		default:
			// x400Address and ediPartyName have no C509 encoding
			return false;
		}
	}

	internal static GeneralName DecodeGeneralName(bool nativeForm, CborDecoder @in, bool constraintContext) {
		int type = @in.ReadInt();
		switch (type) {
		case GN_OTHER_NAME_MAC_ADDRESS:
			{
				byte[] mac = @in.ReadByteString();
				if (mac.Length != 6 && mac.Length != 8) {
					throw new System.IO.IOException("C509 MACAddress otherName must hold 6 or 8 octets");
				}
				return new GeneralName(GeneralName.OtherName, new OtherName(id_on_MACAddress, new DerOctetString(mac)));
			}
		case GN_OTHER_NAME_SMTP_UTF8_MAILBOX:
			return new GeneralName(GeneralName.OtherName, new OtherName(id_on_SmtpUTF8Mailbox, new DerUtf8String(@in.ReadTextString())));
		case GN_OTHER_NAME_HARDWARE_MODULE_NAME:
			{
				int count = @in.ReadArrayHeader();
				if (count != 2) {
					throw new System.IO.IOException("malformed C509 hardwareModuleName otherName");
				}
				DerObjectIdentifier hwType = C509Oids.FromContents(@in.ReadByteString());
				byte[] hwSerialNum = @in.ReadByteString();
				return new GeneralName(GeneralName.OtherName, new OtherName(id_on_hardwareModuleName, new DerSequence(new Asn1Encodable[] { hwType, new DerOctetString(hwSerialNum) })));
			}
		case GN_OTHER_NAME:
			{
				int count = @in.ReadArrayHeader();
				if (count != 2) {
					throw new System.IO.IOException("malformed C509 otherName");
				}
				DerObjectIdentifier typeId = C509Oids.FromContents(@in.ReadByteString());
				byte[] valueEncoding = @in.ReadByteString();
				Asn1Object value;
				try {
					value = Asn1Object.FromByteArray(valueEncoding);
				}
				catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
					throw new System.IO.IOException("malformed C509 otherName value");
				}
				return new GeneralName(GeneralName.OtherName, new OtherName(typeId, value));
			}
		case GN_RFC822_NAME:
			return new GeneralName(GeneralName.Rfc822Name, @in.ReadTextString());
		case GN_DNS_NAME:
			return new GeneralName(GeneralName.DnsName, @in.ReadTextString());
		case GN_DIRECTORY_NAME:
			return new GeneralName(GeneralName.DirectoryName, C509Name.Parse(nativeForm, @in).ToX500Name());
		case GN_URI:
			return new GeneralName(GeneralName.UniformResourceIdentifier, @in.ReadTextString());
		case GN_IP_ADDRESS:
			{
				byte[] octets = @in.ReadByteString();
				if (constraintContext) {
					octets = PrefixLengthToMask(octets);
				}
				else if (octets.Length != 4 && octets.Length != 16) {
					throw new System.IO.IOException("C509 iPAddress must hold 4 or 16 octets");
				}
				return new GeneralName(GeneralName.IPAddress, new DerOctetString(octets));
			}
		case GN_REGISTERED_ID:
			return new GeneralName(GeneralName.RegisteredID, C509Oids.FromContents(@in.ReadByteString()));
		default:
			throw new System.IO.IOException("unknown C509 general name value: " + type);
		}
	}

	internal static GeneralNames DecodeGeneralNames(bool nativeForm, CborDecoder @in, bool constraintContext) {
		int count = @in.ReadArrayHeader();
		if (count == 0 || (count & 1) != 0) {
			throw new System.IO.IOException("C509 GeneralNames must hold (type, value) pairs");
		}
		GeneralName[] names = new GeneralName[count / 2];
		for (int i = 0; i != names.Length; i++) {
			names[i] = DecodeGeneralName(nativeForm, @in, constraintContext);
		}
		return new GeneralNames(names);
	}

	/*
	 * Convert an RFC 5280 name constraint address (address followed by a mask of the
	 * same length) to the RFC 9549 form used by C509 (address followed by a single
	 * prefix length octet), returning null when the mask is not a contiguous prefix.
	 */
	private static byte[] MaskToPrefixLength(byte[] addressAndMask) {
		if (addressAndMask.Length != 8 && addressAndMask.Length != 32) {
			return null;
		}
		int addrLen = addressAndMask.Length / 2;
		int prefixLength = -1;
		bool seenZero = false;
		int bits = 0;
		for (int i = 0; i != addrLen; i++) {
			int m = addressAndMask[addrLen + i] & 0xFF;
			for (int b = 7; b >= 0; b--) {
				bool one = (m & (1 << b)) != 0;
				if (one) {
					if (seenZero) {
						return null;
					}
					bits++;
				}
				else {
					seenZero = true;
				}
			}
		}
		prefixLength = bits;
		byte[] result = new byte[addrLen + 1];
		JavaSystem.Arraycopy(addressAndMask, 0, result, 0, addrLen);
		result[addrLen] = (byte)prefixLength;
		return result;
	}

	private static byte[] PrefixLengthToMask(byte[] addressAndPrefix) {
		if (addressAndPrefix.Length != 5 && addressAndPrefix.Length != 17) {
			throw new System.IO.IOException("C509 name constraint iPAddress must hold 5 or 17 octets");
		}
		int addrLen = addressAndPrefix.Length - 1;
		int prefixLength = addressAndPrefix[addrLen] & 0xFF;
		if (prefixLength > addrLen * 8) {
			throw new System.IO.IOException("C509 name constraint prefix length out of range");
		}
		byte[] result = new byte[addrLen * 2];
		JavaSystem.Arraycopy(addressAndPrefix, 0, result, 0, addrLen);
		for (int i = 0; i != prefixLength; i++) {
			result[addrLen + i / 8] |= (byte)(0x80 >>> (i % 8));
		}
		return result;
	}

	/*
	 * CRL Distribution Points / Freshest CRL.
	 */
	private static bool EncodeDistributionPoints(bool nativeForm, CborEncoder @out, byte[] extnValue) {
		CrlDistPoint crldp = CrlDistPoint.GetInstance(Asn1Object.FromByteArray(extnValue));
		DistributionPoint[] points = crldp.GetDistributionPoints();
		if (points.Length == 0) {
			return false;
		}
		// gather (uris, reasons, crlIssuer) for each point, or fail
		string[][] uris = new string[points.Length][];
		DerBitString[] reasons = new DerBitString[points.Length];
		X500Name[] crlIssuers = new X500Name[points.Length];
		for (int i = 0; i != points.Length; i++) {
			DistributionPoint dp = points[i];
			DistributionPointName dpn = dp.GetDistributionPoint();
			if (dpn == null || dpn.Type != DistributionPointName.FullName) {
				return false;
			}
			GeneralName[] gns = GeneralNames.GetInstance(dpn.Name).GetNames();
			if (gns.Length == 0) {
				return false;
			}
			uris[i] = new string[gns.Length];
			for (int j = 0; j != gns.Length; j++) {
				if (gns[j].TagNo != GeneralName.UniformResourceIdentifier) {
					return false;
				}
				uris[i][j] = Asn1ia5String.GetInstance(gns[j].Name).GetString();
			}
			reasons[i] = dp.Reasons == null ? null : DerBitString.GetInstance(dp.Reasons);
			if (dp.CrlIssuer != null) {
				GeneralName[] issuerNames = dp.CrlIssuer.GetNames();
				if (issuerNames.Length != 1 || issuerNames[0].TagNo != GeneralName.DirectoryName) {
					return false;
				}
				crlIssuers[i] = X500Name.GetInstance(issuerNames[0].Name);
			}
		}
		if (points.Length == 1 && uris[0].Length == 1 && reasons[0] == null && crlIssuers[0] == null) {
			@out.WriteTextString(uris[0][0]);
			return true;
		}
		@out.WriteArrayHeader(points.Length);
		for (int i = 0; i != points.Length; i++) {
			@out.WriteArrayHeader(3);
			if (uris[i].Length == 1) {
				@out.WriteTextString(uris[i][0]);
			}
			else {
				@out.WriteArrayHeader(uris[i].Length);
				for (int j = 0; j != uris[i].Length; j++) {
					@out.WriteTextString(uris[i][j]);
				}
			}
			if (reasons[i] == null) {
				@out.WriteNull();
			}
			else {
				@out.WriteUnsignedInteger(NamedBitsToUint(reasons[i]));
			}
			if (crlIssuers[i] == null) {
				@out.WriteNull();
			}
			else {
				try {
					C509Name.FromX500Name(nativeForm, crlIssuers[i]).EncodeTo(@out);
				}
				catch (System.ArgumentException e) {
					return false;
				}
			}
		}
		return true;
	}

	private static byte[] DecodeDistributionPoints(bool nativeForm, CborDecoder @in) {
		if (@in.PeekMajorType() == CborType.TEXT_STRING) {
			return DerEncode(new CrlDistPoint(new DistributionPoint[] { BuildDistributionPoint(new string[] { @in.ReadTextString() }, null, null) }));
		}
		int count = @in.ReadArrayHeader();
		if (count == 0) {
			throw new System.IO.IOException("C509 CRLDistributionPoints cannot be empty");
		}
		DistributionPoint[] points = new DistributionPoint[count];
		for (int i = 0; i != count; i++) {
			int fields = @in.ReadArrayHeader();
			if (fields != 3) {
				throw new System.IO.IOException("malformed C509 DistributionPointName");
			}
			string[] uris;
			if (@in.PeekMajorType() == CborType.ARRAY) {
				int uriCount = @in.ReadArrayHeader();
				if (uriCount < 2) {
					throw new System.IO.IOException("C509 DistributionPointName fullName array must hold at least 2 names");
				}
				uris = new string[uriCount];
				for (int j = 0; j != uriCount; j++) {
					uris[j] = @in.ReadTextString();
				}
			}
			else {
				uris = new string[] { @in.ReadTextString() };
			}
			long? reasons = null;
			if (@in.NextIsNull()) {
				@in.ReadNull();
			}
			else {
				reasons = Longs.ValueOf(@in.ReadUnsignedInteger());
			}
			X500Name crlIssuer = null;
			if (@in.NextIsNull()) {
				@in.ReadNull();
			}
			else {
				crlIssuer = C509Name.Parse(nativeForm, @in).ToX500Name();
			}
			points[i] = BuildDistributionPoint(uris, reasons, crlIssuer);
		}
		return DerEncode(new CrlDistPoint(points));
	}

	private static DistributionPoint BuildDistributionPoint(string[] uris, long? reasons, X500Name crlIssuer) {
		GeneralName[] gns = new GeneralName[uris.Length];
		for (int i = 0; i != uris.Length; i++) {
			gns[i] = new GeneralName(GeneralName.UniformResourceIdentifier, uris[i]);
		}
		DistributionPointName dpn = new DistributionPointName(new GeneralNames(gns));
		ReasonFlags reasonFlags = null;
		if (reasons != null) {
			reasonFlags = new ReasonFlags(UintToNamedBits(reasons.LongValue()));
		}
		GeneralNames issuerNames = null;
		if (crlIssuer != null) {
			issuerNames = new GeneralNames(new GeneralName(crlIssuer));
		}
		return new DistributionPoint(dpn, reasonFlags, issuerNames);
	}

	/*
	 * Certificate Policies.
	 */
	private static void WritePolicyId(bool nativeForm, CborEncoder @out, DerObjectIdentifier policy) {
		long? code = CodeFor(nativeForm, policyOidToCode, policyCodeToOid, C509UnregisteredCodes.CERTIFICATE_POLICY, policy);
		if (code != null) {
			@out.WriteInteger(code.LongValue());
		}
		else {
			@out.WriteByteString(C509Oids.ToContents(policy));
		}
	}

	private static DerObjectIdentifier ReadPolicyId(bool nativeForm, CborDecoder @in) {
		if (@in.PeekMajorType() == CborType.BYTE_STRING) {
			return ReadOid(nativeForm, @in);
		}
		long code = @in.ReadInteger();
		DerObjectIdentifier policy = policyCodeToOid.Get(Longs.ValueOf(code));
		if (policy == null) {
			if (!nativeForm) {
				throw new System.IO.IOException("unknown C509 certificate policy value: " + code);
			}
			policy = C509UnregisteredCodes.ToOID(C509UnregisteredCodes.CERTIFICATE_POLICY, code);
		}
		return policy;
	}

	internal static bool IsRegisteredPolicy(long code) {
		return policyCodeToOid.ContainsKey(Longs.ValueOf(code));
	}

	internal static bool IsRegisteredExtendedKeyUsage(long code) {
		return ekuCodeToOid.ContainsKey(Longs.ValueOf(code));
	}

	/*
	 * Return the int code an object identifier is written as: its registry value or,
	 * in a natively signed structure, the unregistered code it stands in for. Null
	 * means the ~oid form.
	 */
	private static long? CodeFor(bool nativeForm, Map<DerObjectIdentifier, long?> oidToCode, Map<long?, DerObjectIdentifier> codeToOid, DerObjectIdentifier arc, DerObjectIdentifier oid) {
		long? code = oidToCode.Get(oid);
		if (code == null && nativeForm) {
			code = C509UnregisteredCodes.CodeOf(arc, oid);
			if (code != null && codeToOid.ContainsKey(code)) {
				throw new System.IO.IOException("C509 unregistered code identifier " + oid + " names a registered value");
			}
		}
		return code;
	}

	private static DerObjectIdentifier ReadOid(bool nativeForm, CborDecoder @in) {
		DerObjectIdentifier oid = C509Oids.FromContents(@in.ReadByteString());
		C509UnregisteredCodes.CheckNotStandIn(nativeForm, oid);
		return oid;
	}

	private static bool EncodeCertificatePolicies(bool nativeForm, CborEncoder @out, byte[] extnValue) {
		Asn1Sequence seq = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(extnValue));
		int count = seq.Count;
		if (count == 0) {
			return false;
		}
		// first pass: check every policy and qualifier is representable
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		CborEncoder tmp = new CborEncoder(bOut);
		for (int i = 0; i != count; i++) {
			PolicyInformation policy = PolicyInformation.GetInstance(seq.GetObjectAt(i));
			WritePolicyId(nativeForm, tmp, policy.PolicyIdentifier);
			Asn1Sequence qualifiers = policy.PolicyQualifiers;
			int qualifierCount = qualifiers == null ? 0 : qualifiers.Count;
			tmp.WriteArrayHeader(2 * qualifierCount);
			for (int j = 0; j != qualifierCount; j++) {
				PolicyQualifierInfo qualifier = PolicyQualifierInfo.GetInstance(qualifiers.GetObjectAt(j));
				DerObjectIdentifier qualifierId = qualifier.PolicyQualifierId;
				if (id_qt_cps.Equals(qualifierId)) {
					tmp.WriteInteger(1);
					tmp.WriteTextString(Asn1ia5String.GetInstance(qualifier.Qualifier).GetString());
				}
				else if (id_qt_unotice.Equals(qualifierId)) {
					UserNotice notice = UserNotice.GetInstance(qualifier.Qualifier);
					if (notice.NoticeRef != null || notice.ExplicitText == null) {
						return false;
					}
					DisplayText text = notice.ExplicitText;
					if (!(text.ToAsn1Object() is Asn1utf8String)) {
						return false;
					}
					tmp.WriteInteger(2);
					tmp.WriteTextString(text.GetString());
				}
				else {
					// the qualifier value's type could not be recovered on decode
					return false;
				}
			}
		}
		@out.WriteArrayHeader(2 * count);
		@out.WriteEncoded(bOut.ToByteArray());
		return true;
	}

	private static byte[] DecodeCertificatePolicies(bool nativeForm, CborDecoder @in) {
		int count = @in.ReadArrayHeader();
		if (count == 0 || (count & 1) != 0) {
			throw new System.IO.IOException("malformed C509 CertificatePolicies value");
		}
		Asn1EncodableVector policies = new Asn1EncodableVector();
		for (int i = 0; i != count; i += 2) {
			DerObjectIdentifier policyId = ReadPolicyId(nativeForm, @in);
			int qualifierCount = @in.ReadArrayHeader();
			if ((qualifierCount & 1) != 0) {
				throw new System.IO.IOException("malformed C509 PolicyQualifierInfo value");
			}
			if (qualifierCount == 0) {
				policies.Add(new PolicyInformation(policyId));
				continue;
			}
			Asn1EncodableVector qualifiers = new Asn1EncodableVector();
			for (int j = 0; j != qualifierCount; j += 2) {
				if (@in.PeekMajorType() == CborType.BYTE_STRING) {
					throw new System.IO.IOException("C509 policy qualifier with OID identifier cannot be reconstructed");
				}
				int qualifierId = @in.ReadInt();
				string text = @in.ReadTextString();
				if (qualifierId == 1) {
					qualifiers.Add(new PolicyQualifierInfo(text));
				}
				else if (qualifierId == 2) {
					qualifiers.Add(new PolicyQualifierInfo(id_qt_unotice, new UserNotice(null, new DisplayText(DisplayText.ContentTypeUtf8String, text))));
				}
				else {
					throw new System.IO.IOException("unknown C509 policy qualifier value: " + qualifierId);
				}
			}
			policies.Add(new PolicyInformation(policyId, new DerSequence(qualifiers)));
		}
		return DerEncode(new DerSequence(policies));
	}

	/*
	 * Name Constraints.
	 */
	private static bool EncodeNameConstraints(bool nativeForm, CborEncoder @out, byte[] extnValue) {
		NameConstraints nc = NameConstraints.GetInstance(Asn1Object.FromByteArray(extnValue));
		GeneralSubtree[] permitted = nc.GetPermittedSubtreesArray();
		GeneralSubtree[] excluded = nc.GetExcludedSubtreesArray();
		if (permitted == null && excluded == null) {
			return false;
		}
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		CborEncoder tmp = new CborEncoder(bOut);
		if (!EncodeGeneralSubtrees(nativeForm, tmp, permitted)) {
			return false;
		}
		if (!EncodeGeneralSubtrees(nativeForm, tmp, excluded)) {
			return false;
		}
		@out.WriteArrayHeader(2);
		@out.WriteEncoded(bOut.ToByteArray());
		return true;
	}

	private static bool EncodeGeneralSubtrees(bool nativeForm, CborEncoder @out, GeneralSubtree[] subtrees) {
		if (subtrees == null) {
			@out.WriteNull();
			return true;
		}
		if (subtrees.Length == 0) {
			return false;
		}
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		CborEncoder tmp = new CborEncoder(bOut);
		for (int i = 0; i != subtrees.Length; i++) {
			// the minimum and maximum fields are not used and are omitted (Section 3.3)
			if (subtrees[i].Minimum.Signum() != 0 || subtrees[i].Maximum != null) {
				return false;
			}
			if (!EncodeGeneralName(nativeForm, tmp, subtrees[i].Base, true)) {
				return false;
			}
		}
		@out.WriteArrayHeader(2 * subtrees.Length);
		@out.WriteEncoded(bOut.ToByteArray());
		return true;
	}

	private static byte[] DecodeNameConstraints(bool nativeForm, CborDecoder @in) {
		int count = @in.ReadArrayHeader();
		if (count != 2) {
			throw new System.IO.IOException("malformed C509 NameConstraints value");
		}
		GeneralSubtree[] permitted = DecodeGeneralSubtrees(nativeForm, @in);
		GeneralSubtree[] excluded = DecodeGeneralSubtrees(nativeForm, @in);
		if (permitted == null && excluded == null) {
			throw new System.IO.IOException("C509 NameConstraints must hold at least one subtree list");
		}
		return DerEncode(new NameConstraints(permitted, excluded));
	}

	private static GeneralSubtree[] DecodeGeneralSubtrees(bool nativeForm, CborDecoder @in) {
		if (@in.NextIsNull()) {
			@in.ReadNull();
			return null;
		}
		int count = @in.ReadArrayHeader();
		if (count == 0 || (count & 1) != 0) {
			throw new System.IO.IOException("malformed C509 GeneralSubtrees value");
		}
		GeneralSubtree[] subtrees = new GeneralSubtree[count / 2];
		for (int i = 0; i != subtrees.Length; i++) {
			subtrees[i] = new GeneralSubtree(DecodeGeneralName(nativeForm, @in, true));
		}
		return subtrees;
	}

	/*
	 * RFC 3779 IPAddrBlocks. The ASN.1 BIT STRING of each IPAddress is treated as the
	 * byte sequence unusedBits || value; for the int representation the values are
	 * (unusedBits + 1) || value read as a big-endian integer (the +1 guarantees a
	 * non-zero leading byte so the length round-trips), delta-coded against the
	 * previous address; the byte representation carries unusedBits || value verbatim.
	 */
	private static bool EncodeIPAddrBlocks(CborEncoder @out, byte[] extnValue) {
		Asn1Sequence blocks = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(extnValue));
		int familyCount = blocks.Count;
		if (familyCount == 0) {
			return false;
		}
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		CborEncoder tmp = new CborEncoder(bOut);
		for (int i = 0; i != familyCount; i++) {
			Asn1Sequence family = Asn1Sequence.GetInstance(blocks.GetObjectAt(i));
			if (family.Count != 2) {
				return false;
			}
			byte[] addressFamily = Asn1OctetString.GetInstance(family.GetObjectAt(0)).GetOctets();
			if (addressFamily.Length != 2 && addressFamily.Length != 3) {
				return false;
			}
			tmp.WriteUnsignedInteger(((addressFamily[0] & 0xFF) << 8) | (addressFamily[1] & 0xFF));
			if (addressFamily.Length == 3) {
				tmp.WriteUnsignedInteger(addressFamily[2] & 0xFF);
			}
			else {
				tmp.WriteNull();
			}
			Asn1Encodable choice = family.GetObjectAt(1);
			if (choice is Asn1Null) {
				tmp.WriteNull();
				continue;
			}
			Asn1Sequence entries = Asn1Sequence.GetInstance(choice);
			// collect the byte sequences
			Vector<byte[][]> collected = new Vector<byte[][]>();
			bool intForm = true;
			for (int j = 0; j != entries.Count; j++) {
				Asn1Encodable entry = entries.GetObjectAt(j);
				byte[][] seqs;
				if (entry is DerBitString) {
					seqs = new byte[][] { BitStringByteSequence(DerBitString.GetInstance(entry)) };
				}
				else {
					Asn1Sequence range = Asn1Sequence.GetInstance(entry);
					if (range.Count != 2) {
						return false;
					}
					seqs = new byte[][] { BitStringByteSequence(DerBitString.GetInstance(range.GetObjectAt(0))), BitStringByteSequence(DerBitString.GetInstance(range.GetObjectAt(1))) };
				}
				for (int k = 0; k != seqs.Length; k++) {
					if (seqs[k].Length > 8) {
						intForm = false;
					}
				}
				collected.AddElement(seqs);
			}
			tmp.WriteArrayHeader(collected.Size());
			BigInteger previous = null;
			for (int j = 0; j != collected.Size(); j++) {
				byte[][] seqs = collected.ElementAt(j);
				if (intForm) {
					BigInteger[] encodedValues = new BigInteger[seqs.Length];
					for (int k = 0; k != seqs.Length; k++) {
						byte[] seq = seqs[k];
						byte[] shifted = new byte[seq.Length];
						JavaSystem.Arraycopy(seq, 1, shifted, 1, seq.Length - 1);
						shifted[0] = (byte)((sbyte)seq[0] + 1);
						BigInteger value = new BigInteger(1, shifted);
						encodedValues[k] = previous == null ? value : value.Subtract(previous);
						previous = value;
					}
					if (seqs.Length == 1) {
						tmp.WriteInteger(encodedValues[0]);
					}
					else {
						tmp.WriteArrayHeader(2);
						tmp.WriteInteger(encodedValues[0]);
						tmp.WriteInteger(encodedValues[1]);
					}
				}
				else {
					if (seqs.Length == 1) {
						tmp.WriteByteString(seqs[0]);
					}
					else {
						tmp.WriteArrayHeader(2);
						tmp.WriteByteString(seqs[0]);
						tmp.WriteByteString(seqs[1]);
					}
				}
			}
		}
		@out.WriteArrayHeader(CountIPFamilyItems(blocks));
		@out.WriteEncoded(bOut.ToByteArray());
		return true;
	}

	private static int CountIPFamilyItems(Asn1Sequence blocks) {
		return 3 * blocks.Count;
	}

	private static byte[] BitStringByteSequence(DerBitString bits) {
		byte[] value = bits.GetBytes();
		byte[] seq = new byte[value.Length + 1];
		seq[0] = (byte)bits.PadBits;
		JavaSystem.Arraycopy(value, 0, seq, 1, value.Length);
		return seq;
	}

	private static DerBitString ByteSequenceToBitString(byte[] seq) {
		if (seq.Length < 1) {
			throw new System.IO.IOException("malformed C509 IPAddress byte sequence");
		}
		int unusedBits = seq[0] & 0xFF;
		if (unusedBits > 7 || (seq.Length == 1 && unusedBits != 0)) {
			throw new System.IO.IOException("malformed C509 IPAddress byte sequence");
		}
		byte[] value = new byte[seq.Length - 1];
		JavaSystem.Arraycopy(seq, 1, value, 0, value.Length);
		return new DerBitString(value, unusedBits);
	}

	private static byte[] DecodeIPAddrBlocks(CborDecoder @in) {
		int itemCount = @in.ReadArrayHeader();
		if (itemCount == 0 || itemCount % 3 != 0) {
			throw new System.IO.IOException("malformed C509 IPAddrBlocks value");
		}
		Asn1EncodableVector families = new Asn1EncodableVector();
		for (int i = 0; i != itemCount; i += 3) {
			long afi = @in.ReadUnsignedInteger();
			if (afi > 0xFFFF) {
				throw new System.IO.IOException("C509 AFI out of range");
			}
			int safi = -1;
			if (@in.NextIsNull()) {
				@in.ReadNull();
			}
			else {
				long safiValue = @in.ReadUnsignedInteger();
				if (safiValue > 0xFF) {
					throw new System.IO.IOException("C509 SAFI out of range");
				}
				safi = (int)safiValue;
			}
			byte[] addressFamily = new byte[safi < 0 ? 2 : 3];
			addressFamily[0] = (byte)(afi >>> 8);
			addressFamily[1] = (byte)afi;
			if (safi >= 0) {
				addressFamily[2] = (byte)safi;
			}
			Asn1Encodable choice;
			if (@in.NextIsNull()) {
				@in.ReadNull();
				choice = DerNull.Instance;
			}
			else {
				int entryCount = @in.ReadArrayHeader();
				if (entryCount == 0) {
					throw new System.IO.IOException("C509 IPAddressChoice cannot be empty");
				}
				Asn1EncodableVector entries = new Asn1EncodableVector();
				BigInteger previous = null;
				for (int j = 0; j != entryCount; j++) {
					int major = @in.PeekMajorType();
					if (major == CborType.BYTE_STRING) {
						entries.Add(ByteSequenceToBitString(@in.ReadByteString()));
					}
					else if (major == CborType.ARRAY) {
						int pair = @in.ReadArrayHeader();
						if (pair != 2) {
							throw new System.IO.IOException("malformed C509 address range");
						}
						if (@in.PeekMajorType() == CborType.BYTE_STRING) {
							DerBitString min = ByteSequenceToBitString(@in.ReadByteString());
							DerBitString max = ByteSequenceToBitString(@in.ReadByteString());
							entries.Add(new DerSequence(new Asn1Encodable[] { min, max }));
						}
						else {
							BigInteger min = ApplyDelta(@in.ReadBigInteger(), previous);
							previous = min;
							BigInteger max = ApplyDelta(@in.ReadBigInteger(), previous);
							previous = max;
							entries.Add(new DerSequence(new Asn1Encodable[] { IntToBitString(min), IntToBitString(max) }));
						}
					}
					else {
						BigInteger value = ApplyDelta(@in.ReadBigInteger(), previous);
						previous = value;
						entries.Add(IntToBitString(value));
					}
				}
				choice = new DerSequence(entries);
			}
			families.Add(new DerSequence(new Asn1Encodable[] { new DerOctetString(addressFamily), choice }));
		}
		return DerEncode(new DerSequence(families));
	}

	private static BigInteger ApplyDelta(BigInteger delta, BigInteger previous) {
		BigInteger value = previous == null ? delta : previous.Add(delta);
		if (value.Signum() <= 0) {
			throw new System.IO.IOException("malformed C509 delta-coded address value");
		}
		return value;
	}

	private static DerBitString IntToBitString(BigInteger value) {
		byte[] seq = BigIntegers.AsUnsignedByteArray(value);
		if (seq.Length < 1 || seq.Length > 8) {
			throw new System.IO.IOException("C509 int-coded IPAddress out of range");
		}
		int unusedBits = (seq[0] & 0xFF) - 1;
		if (unusedBits > 7 || (seq.Length == 1 && unusedBits != 0)) {
			throw new System.IO.IOException("malformed C509 int-coded IPAddress");
		}
		byte[] bitValue = new byte[seq.Length - 1];
		JavaSystem.Arraycopy(seq, 1, bitValue, 0, bitValue.Length);
		return new DerBitString(bitValue, unusedBits);
	}

	/*
	 * RFC 3779 ASIdentifiers. Only the asnum choice is supported; each ASId is
	 * delta-coded against the previous one.
	 */
	private static bool EncodeASIdentifiers(CborEncoder @out, byte[] extnValue) {
		Asn1Sequence asIds = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(extnValue));
		if (asIds.Count != 1) {
			// rdi present (or nothing at all) cannot be represented
			return false;
		}
		Asn1TaggedObject asnum = Asn1TaggedObject.GetInstance(asIds.GetObjectAt(0));
		if (asnum.TagNo != 0) {
			return false;
		}
		Asn1Encodable choice = asnum.GetExplicitBaseObject();
		if (choice is Asn1Null) {
			@out.WriteNull();
			return true;
		}
		Asn1Sequence entries = Asn1Sequence.GetInstance(choice);
		if (entries.Count == 0) {
			return false;
		}
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		CborEncoder tmp = new CborEncoder(bOut);
		BigInteger previous = null;
		for (int i = 0; i != entries.Count; i++) {
			Asn1Encodable entry = entries.GetObjectAt(i);
			if (entry is DerInteger) {
				BigInteger id = ((DerInteger)entry).Value;
				if (id.Signum() < 0 || id.BitLength() > 64) {
					return false;
				}
				tmp.WriteInteger(previous == null ? id : id.Subtract(previous));
				previous = id;
			}
			else {
				Asn1Sequence range = Asn1Sequence.GetInstance(entry);
				if (range.Count != 2) {
					return false;
				}
				BigInteger min = DerInteger.GetInstance(range.GetObjectAt(0)).Value;
				BigInteger max = DerInteger.GetInstance(range.GetObjectAt(1)).Value;
				if (min.Signum() < 0 || min.BitLength() > 64 || max.Signum() < 0 || max.BitLength() > 64) {
					return false;
				}
				tmp.WriteArrayHeader(2);
				tmp.WriteInteger(previous == null ? min : min.Subtract(previous));
				tmp.WriteInteger(max.Subtract(min));
				previous = max;
			}
		}
		@out.WriteArrayHeader(entries.Count);
		@out.WriteEncoded(bOut.ToByteArray());
		return true;
	}

	private static byte[] DecodeASIdentifiers(CborDecoder @in) {
		Asn1Encodable choice;
		if (@in.NextIsNull()) {
			@in.ReadNull();
			choice = DerNull.Instance;
		}
		else {
			int count = @in.ReadArrayHeader();
			if (count == 0) {
				throw new System.IO.IOException("C509 ASIdentifiers cannot be empty");
			}
			Asn1EncodableVector entries = new Asn1EncodableVector();
			BigInteger previous = null;
			for (int i = 0; i != count; i++) {
				if (@in.PeekMajorType() == CborType.ARRAY) {
					int pair = @in.ReadArrayHeader();
					if (pair != 2) {
						throw new System.IO.IOException("malformed C509 ASRange");
					}
					BigInteger min = ApplyASDelta(@in.ReadBigInteger(), previous);
					BigInteger max = ApplyASDelta(@in.ReadBigInteger(), min);
					previous = max;
					entries.Add(new DerSequence(new Asn1Encodable[] { new DerInteger(min), new DerInteger(max) }));
				}
				else {
					BigInteger id = ApplyASDelta(@in.ReadBigInteger(), previous);
					previous = id;
					entries.Add(new DerInteger(id));
				}
			}
			choice = new DerSequence(entries);
		}
		return DerEncode(new DerSequence(new DerTaggedObject(true, 0, choice)));
	}

	private static BigInteger ApplyASDelta(BigInteger delta, BigInteger previous) {
		BigInteger value = previous == null ? delta : previous.Add(delta);
		if (value.Signum() < 0 || value.BitLength() > 64) {
			throw new System.IO.IOException("malformed C509 delta-coded AS identifier");
		}
		return value;
	}

	private static Asn1Encodable ReadEKUPurpose(bool nativeForm, CborDecoder @in) {
		if (@in.PeekMajorType() == CborType.BYTE_STRING) {
			return ReadOid(nativeForm, @in);
		}
		long code = @in.ReadInteger();
		DerObjectIdentifier purpose = ekuCodeToOid.Get(Longs.ValueOf(code));
		if (purpose == null) {
			if (!nativeForm) {
				throw new System.IO.IOException("unknown C509 extended key usage value: " + code);
			}
			purpose = C509UnregisteredCodes.ToOID(C509UnregisteredCodes.EXTENDED_KEY_USAGE, code);
		}
		return purpose;
	}

	private static void WriteUintOrNull(CborEncoder @out, BigInteger value) {
		if (value == null) {
			@out.WriteNull();
		}
		else {
			if (value.Signum() < 0 || value.BitLength() > 64) {
				throw new System.IO.IOException("value out of range");
			}
			@out.WriteInteger(value);
		}
	}

	private static BigInteger ReadUintOrNull(CborDecoder @in) {
		if (@in.NextIsNull()) {
			@in.ReadNull();
			return null;
		}
		return @in.ReadUnsignedBigInteger();
	}

	internal static BigInteger ReadBiguint(CborDecoder @in) {
		byte[] magnitude = @in.ReadByteString();
		if (magnitude.Length > 0 && magnitude[0] == 0) {
			throw new System.IO.IOException("C509 biguint with leading zero octet");
		}
		return new BigInteger(1, magnitude);
	}

	internal static byte[] DerEncode(Asn1Encodable value) {
		return value.ToAsn1Object().GetEncoded(IAsn1Encoding.DER);
	}

	/*
	 * For a value assembled here from primitives rather than through its ASN.1 type. DER
	 * in general needs knowledge of the type that a hand-built structure does not carry,
	 * most often that a field equal to its DEFAULT value is omitted. Before adding a
	 * caller, check the type's definition for DEFAULT fields, and prefer the ASN.1 class
	 * where one exists (as for BasicConstraints and PolicyConstraints), since it owns
	 * those rules.
	 */
	internal static byte[] DerEncode(Asn1Object value) {
		return value.GetEncoded(IAsn1Encoding.DER);
	}

	private C509ExtensionValueCodec() {
	}

	static C509ExtensionValueCodec() {
		id_on = X509ObjectIdentifiers.IdPkix.Branch("8");
		id_on_hardwareModuleName = id_on.Branch("4");
		id_on_SmtpUTF8Mailbox = id_on.Branch("9");
		id_on_MACAddress = id_on.Branch("12");
		ekuCodeToOid = new HashMap<long?, DerObjectIdentifier>();
		ekuOidToCode = new HashMap<DerObjectIdentifier, long?>();
		policyCodeToOid = new HashMap<long?, DerObjectIdentifier>();
		policyOidToCode = new HashMap<DerObjectIdentifier, long?>();
		accessCodeToOid = new HashMap<long?, DerObjectIdentifier>();
		accessOidToCode = new HashMap<DerObjectIdentifier, long?>();
		id_qt_cps = PolicyQualifierID.IdQtCps;
		id_qt_unotice = PolicyQualifierID.IdQtUnotice;
		{
			// Figure 16: C509 Extended Key Usages
			RegisterTable(ekuCodeToOid, ekuOidToCode, 0, KeyPurposeID.AnyExtendedKeyUsage.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 1, KeyPurposeID.IdKPServerAuth.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 2, KeyPurposeID.IdKPClientAuth.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 3, KeyPurposeID.IdKPCodeSigning.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 4, KeyPurposeID.IdKPEmailProtection.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 8, KeyPurposeID.IdKPTimeStamping.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 9, KeyPurposeID.IdKPOcspSigning.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 10, KeyPurposeID.id_kp_pkinitClientAuth.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 11, KeyPurposeID.id_kp_pkinitKdc.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 12, KeyPurposeID.id_kp_secureShellClient.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 13, KeyPurposeID.id_kp_secureShellServer.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 14, KeyPurposeID.id_kp_bundleSecurity.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 15, KeyPurposeID.id_kp_cmcCA.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 16, KeyPurposeID.id_kp_cmcRA.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 17, KeyPurposeID.id_kp_cmcArchive.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 18, KeyPurposeID.id_kp_cmKGA.ToOID());
			RegisterTable(ekuCodeToOid, ekuOidToCode, 20, "1.3.6.1.4.1.45605.1");
			// Figure 13: C509 Certificate Policies
			RegisterTable(policyCodeToOid, policyOidToCode, 0, "2.5.29.32.0");
			RegisterTable(policyCodeToOid, policyOidToCode, 1, "2.23.140.1.2.1");
			RegisterTable(policyCodeToOid, policyOidToCode, 2, "2.23.140.1.2.2");
			RegisterTable(policyCodeToOid, policyOidToCode, 3, "2.23.140.1.2.3");
			RegisterTable(policyCodeToOid, policyOidToCode, 4, "2.23.140.1.1");
			RegisterTable(policyCodeToOid, policyOidToCode, 7, "1.3.6.1.5.5.7.14.2");
			RegisterTable(policyCodeToOid, policyOidToCode, 8, "1.3.6.1.5.5.7.14.3");
			RegisterTable(policyCodeToOid, policyOidToCode, 24, "2.23.146.1.2.1.0");
			RegisterTable(policyCodeToOid, policyOidToCode, 25, "2.23.146.1.2.1.1");
			RegisterTable(policyCodeToOid, policyOidToCode, 26, "2.23.146.1.2.1.0.0.0.0.0");
			RegisterTable(policyCodeToOid, policyOidToCode, 27, "2.23.146.1.2.1.2");
			RegisterTable(policyCodeToOid, policyOidToCode, 28, "2.23.146.1.2.1.0.0.0");
			RegisterTable(policyCodeToOid, policyOidToCode, 29, "2.23.146.1.2.1.3");
			RegisterTable(policyCodeToOid, policyOidToCode, 30, "2.23.146.1.2.1.0.0.1.0");
			RegisterTable(policyCodeToOid, policyOidToCode, 31, "2.23.146.1.2.1.4");
			RegisterTable(policyCodeToOid, policyOidToCode, 32, "2.23.146.1.2.1.0.0.1.1");
			RegisterTable(policyCodeToOid, policyOidToCode, 33, "2.23.146.1.2.1.5");
			RegisterTable(policyCodeToOid, policyOidToCode, 34, "2.23.146.1.2.1.0.0.1.2");
			RegisterTable(policyCodeToOid, policyOidToCode, 35, "2.23.146.1.2.1.6");
			RegisterTable(policyCodeToOid, policyOidToCode, 36, "2.23.146.1.2.1.0.0.2.0");
			RegisterTable(policyCodeToOid, policyOidToCode, 37, "2.23.146.1.2.1.7");
			RegisterTable(policyCodeToOid, policyOidToCode, 38, "2.23.146.1.2.1.0.0.2.1");
			// Figure 15: C509 Information Accesses
			RegisterTable(accessCodeToOid, accessOidToCode, 1, X509ObjectIdentifiers.IdADOcsp);
			RegisterTable(accessCodeToOid, accessOidToCode, 2, X509ObjectIdentifiers.IdADCAIssuers);
			RegisterTable(accessCodeToOid, accessOidToCode, 3, X509ObjectIdentifiers.IdAD.Branch("3"));
			RegisterTable(accessCodeToOid, accessOidToCode, 5, X509ObjectIdentifiers.IdAD.Branch("5"));
			RegisterTable(accessCodeToOid, accessOidToCode, 10, X509ObjectIdentifiers.IdAD.Branch("10"));
			RegisterTable(accessCodeToOid, accessOidToCode, 11, X509ObjectIdentifiers.IdAD.Branch("11"));
			RegisterTable(accessCodeToOid, accessOidToCode, 13, X509ObjectIdentifiers.IdAD.Branch("13"));
		}
	}
}
