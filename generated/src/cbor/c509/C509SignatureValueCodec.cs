namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CborDecoder = Org.BouncyCastle.Cbor.CborDecoder;
using CborEncoder = Org.BouncyCastle.Cbor.CborEncoder;
using CborType = Org.BouncyCastle.Cbor.CborType;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DhSigStatic = Org.BouncyCastle.Asn1.Crmf.DhSigStatic;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IssuerAndSerialNumber = Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>
/// The C509 encoding of signature values (Sections 3.1.12, 3.2.2 and 4.2 of
/// draft-ietf-cose-cbor-encoded-cert-21). ECDSA style signatures (the ECDSA and SM2
/// registry entries) are converted from the DER SEQUENCE of two INTEGERs to the fixed
/// width r || s byte string of Section 2.1 of RFC 9053. The RFC 6955 proof-of-possession
/// algorithms (registry values 14 to 16) carry a DhSigStatic rather than a signature:
/// </summary>
/// <remarks>
/// <code>
/// DhSigStatic = MessageDigest / DhSigStaticType
/// MessageDigest = bytes
/// DhSigStaticType = [
///   issuer: Name,
///   certificateSerialNumber: CertificateSerialNumber,
///   hashValue: MessageDigest,
/// ]
/// </code>
/// the bare byte string standing for a DER DhSigStatic without the optional
/// issuerAndSerial and the array for one with it. All other signature values carry the
/// BIT STRING value field as a byte string.
/// </remarks>
internal partial class C509SignatureValueCodec {
	/// <summary>Encode a signature value item.</summary>
	/// <param name="signatureBytes">the BIT STRING value field of the X.509 signature.</param>
	/// <param name="ecdsaWidth">
	/// the field width in octets for an ECDSA style signature, or 0
	///        to derive it from the component lengths (rounded up to the nearest of
	///        the widths of the common curves).
	/// </param>
	internal static byte[] EncodeSignatureValue(bool nativeForm, C509AlgorithmIdentifier signatureAlgorithm, byte[] signatureBytes, int ecdsaWidth) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		CborEncoder @out = new CborEncoder(bOut);
		if (IsEcdsaFormat(signatureAlgorithm)) {
			BigInteger r;
			BigInteger s;
			try {
				Asn1Sequence rs = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(signatureBytes));
				if (rs.Count != 2) {
					throw new System.IO.IOException("malformed ECDSA signature value");
				}
				r = DerInteger.GetInstance(rs.GetObjectAt(0)).Value;
				s = DerInteger.GetInstance(rs.GetObjectAt(1)).Value;
			}
			catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
				throw Exceptions.IoException("malformed ECDSA signature value", e);
			}
			if (r.Signum() < 1 || s.Signum() < 1) {
				// RFC 3279 sec. 2.2.3 declares r and s as INTEGERs, but ECDSA requires
				// r, s >= 1: a non-positive component can never verify, so it is either
				// a broken encoder or an adversarial input - reject at first sight
				throw new System.IO.IOException("malformed ECDSA signature value");
			}
			int rLen = BigIntegers.GetUnsignedByteLength(r);
			int sLen = BigIntegers.GetUnsignedByteLength(s);
			int width = ecdsaWidth;
			if (width <= 0) {
				width = DeriveWidth(JavaMath.Max(rLen, sLen));
			}
			if (rLen > width || sLen > width) {
				throw new System.IO.IOException("ECDSA signature components exceed the requested width");
			}
			byte[] joined = new byte[2 * width];
			BigIntegers.AsUnsignedByteArray(r, joined, 0, width);
			BigIntegers.AsUnsignedByteArray(s, joined, width, width);
			@out.WriteByteString(joined);
			return bOut.ToByteArray();
		}
		if (IsDhSigStaticFormat(signatureAlgorithm)) {
			DhSigStatic dhSig;
			try {
				dhSig = DhSigStatic.GetInstance(Asn1Object.FromByteArray(signatureBytes));
			}
			catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
				throw Exceptions.IoException("malformed DhSigStatic signature value", e);
			}
			IssuerAndSerialNumber issuerAndSerial = dhSig.IssuerAndSerial;
			if (issuerAndSerial == null) {
				@out.WriteByteString(dhSig.GetHashValue());
				return bOut.ToByteArray();
			}
			C509Name issuer;
			try {
				issuer = C509Name.FromX500Name(nativeForm, X500Name.GetInstance(issuerAndSerial.Name));
			}
			catch (System.ArgumentException e) {
				throw Exceptions.IoException("DhSigStatic issuer " + e.Message, e);
			}
			BigInteger serialNumber = issuerAndSerial.SerialNumber.Value;
			C509Certificate.CheckSerialNumber(serialNumber);
			@out.WriteArrayHeader(3);
			issuer.EncodeTo(@out);
			C509Certificate.WriteSerialNumber(@out, serialNumber);
			@out.WriteByteString(dhSig.GetHashValue());
			return bOut.ToByteArray();
		}
		@out.WriteByteString(signatureBytes);
		return bOut.ToByteArray();
	}

	/// <summary>
	/// Round a component length up to the width of the nearest common curve (P-256 and
	/// friends at 32, P-384 at 48, brainpoolP512r1 at 64, P-521 at 66). The choice
	/// only affects which of several equivalent C509 representations is produced -
	/// reconstruction of the DER signature strips the padding again - so an unusual
	/// curve size simply keeps its exact component length.
	/// </summary>
	private static int DeriveWidth(int componentLength) {
		if (componentLength <= 32) {
			return 32;
		}
		if (componentLength <= 48) {
			return 48;
		}
		if (componentLength <= 64) {
			return 64;
		}
		return JavaMath.Max(componentLength, 66);
	}

	/// <summary>
	/// Decode a signature value item back to the BIT STRING value field of the X.509
	/// signature.
	/// </summary>
	internal static byte[] DecodeSignatureValue(bool nativeForm, C509AlgorithmIdentifier signatureAlgorithm, CborDecoder @in) {
		if (IsDhSigStaticFormat(signatureAlgorithm)) {
			if (@in.PeekMajorType() == CborType.ByteString) {
				return C509ExtensionValueCodec.DerEncode(new DhSigStatic(@in.ReadByteString()));
			}
			if (@in.ReadArrayHeader() != 3) {
				throw new System.IO.IOException("C509 DhSigStatic array must have 3 elements");
			}
			X500Name issuer = C509Name.Parse(nativeForm, @in).ToX500Name();
			BigInteger serialNumber = new BigInteger(1, C509Certificate.ReadSerialNumber(@in));
			byte[] hashValue = @in.ReadByteString();
			return C509ExtensionValueCodec.DerEncode(new DhSigStatic(new IssuerAndSerialNumber(global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(issuer), serialNumber), hashValue));
		}
		byte[] value = @in.ReadByteString();
		if (!IsEcdsaFormat(signatureAlgorithm)) {
			return value;
		}
		if (value.Length == 0 || (value.Length & 1) != 0) {
			throw new System.IO.IOException("C509 ECDSA signature value must hold two equal length integers");
		}
		int width = value.Length / 2;
		BigInteger r = BigIntegers.FromUnsignedByteArray(value, 0, width);
		BigInteger s = BigIntegers.FromUnsignedByteArray(value, width, width);
		if (r.Signum() < 1 || s.Signum() < 1) {
			// an all-zero half can never be a valid ECDSA component (r, s >= 1)
			throw new System.IO.IOException("malformed ECDSA signature value");
		}
		return C509ExtensionValueCodec.DerEncode(new DerSequence(new Asn1Encodable[] { new DerInteger(r), new DerInteger(s) }));
	}

	private static bool IsEcdsaFormat(C509AlgorithmIdentifier signatureAlgorithm) {
		int? registryValue = signatureAlgorithm.RegistryValue;
		return registryValue != null && C509SignatureAlgorithm.IsEcdsaFormat(registryValue.IntValue());
	}

	private static bool IsDhSigStaticFormat(C509AlgorithmIdentifier signatureAlgorithm) {
		int? registryValue = signatureAlgorithm.RegistryValue;
		return registryValue != null && C509SignatureAlgorithm.IsDhSigStaticFormat(registryValue.IntValue());
	}

	private C509SignatureValueCodec() {
	}
}
