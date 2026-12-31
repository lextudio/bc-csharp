namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CborDecoder = Org.BouncyCastle.Cbor.CborDecoder;
using CborEncoder = Org.BouncyCastle.Cbor.CborEncoder;
using CborType = Org.BouncyCastle.Cbor.CborType;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using ECNamedCurveTable = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

/// <summary>
/// The C509 encoding of the subjectPublicKey field (Sections 3.1.7 and 3.2.1 of
/// draft-ietf-cose-cbor-encoded-cert-21).
/// </summary>
/// <remarks>
/// For rsaEncryption the two INTEGER value fields are carried as unwrapped unsigned
/// bignums, with the array and exponent omitted when the exponent is 65537. For
/// id-ecPublicKey Weierstrass keys the point may be compressed: a natively signed
/// certificate uses the SEC 1 octets 0x02/0x03/0x04, while a re-encoded certificate
/// uses 0xfe/0xfd in place of 0x02/0x03 to record that the DER encoding held an
/// uncompressed point. For everything else the BIT STRING value field (which must
/// have zero unused bits) is carried as a byte string.
/// </remarks>
internal partial class C509PublicKeyCodec {
	/// <summary>Encode the subjectPublicKey item for the given algorithm.</summary>
	/// <param name="nativeForm">true for a natively signed certificate (type 2).</param>
	internal static byte[] EncodeSubjectPublicKey(C509AlgorithmIdentifier algorithm, SubjectPublicKeyInfo spki, bool compressPoints, bool nativeForm) {
		if (spki.PublicKey.PadBits != 0) {
			throw new System.IO.IOException("C509 subjectPublicKey BIT STRING must have zero unused bits");
		}
		byte[] keyBytes = spki.PublicKey.Bytes;
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		CborEncoder @out = new CborEncoder(bOut);
		int? registryValue = algorithm.RegistryValue;
		if (registryValue != null && registryValue.IntValue() == C509PublicKeyAlgorithm.Rsa) {
			BigInteger modulus;
			BigInteger exponent;
			try {
				Asn1Sequence rsaKey = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(keyBytes));
				if (rsaKey.Count != 2) {
					throw new System.IO.IOException("malformed RSA subjectPublicKey");
				}
				modulus = DerInteger.GetInstance(rsaKey.GetObjectAt(0)).Value;
				exponent = DerInteger.GetInstance(rsaKey.GetObjectAt(1)).Value;
			}
			catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
				throw Exceptions.IoException("malformed RSA subjectPublicKey", e);
			}
			if (modulus.Signum() < 1 || exponent.Signum() < 1) {
				// RFC 3279 sec. 2.3.1 declares modulus and publicExponent as INTEGERs, but
				// RSA requires positive values - reject non-positive ones at first sight
				throw new System.IO.IOException("malformed RSA subjectPublicKey");
			}
			if (exponent.Equals(BigInteger.ValueOf(65537))) {
				@out.WriteByteString(BigIntegers.AsUnsignedByteArray(modulus));
			}
			else {
				@out.WriteArrayHeader(2);
				@out.WriteByteString(BigIntegers.AsUnsignedByteArray(modulus));
				@out.WriteByteString(BigIntegers.AsUnsignedByteArray(exponent));
			}
			return bOut.ToByteArray();
		}
		if (registryValue != null && C509PublicKeyAlgorithm.IsWeierstrassPoint(registryValue.IntValue()) && compressPoints && keyBytes.Length > 1 && keyBytes[0] == 0x04) {
			int coordLength = (keyBytes.Length - 1) / 2;
			bool yOdd = (keyBytes[keyBytes.Length - 1] & 1) != 0;
			byte[] compressed = new byte[1 + coordLength];
			JavaSystem.Arraycopy(keyBytes, 1, compressed, 1, coordLength);
			if (nativeForm) {
				compressed[0] = (byte)(yOdd ? 0x03 : 0x02);
			}
			else {
				compressed[0] = (byte)(yOdd ? 0xFD : 0xFE);
			}
			@out.WriteByteString(compressed);
			return bOut.ToByteArray();
		}
		@out.WriteByteString(keyBytes);
		return bOut.ToByteArray();
	}

	/// <summary>Reconstruct the SubjectPublicKeyInfo the given subjectPublicKey item stands for.</summary>
	internal static SubjectPublicKeyInfo DecodeSubjectPublicKey(C509AlgorithmIdentifier algorithm, byte[] cborItem) {
		CborDecoder @in = new CborDecoder(cborItem);
		int? registryValue = algorithm.RegistryValue;
		byte[] keyBytes;
		if (registryValue != null && registryValue.IntValue() == C509PublicKeyAlgorithm.Rsa) {
			BigInteger modulus;
			BigInteger exponent;
			if (@in.PeekMajorType() == CborType.Array) {
				int count = @in.ReadArrayHeader();
				if (count != 2) {
					throw new System.IO.IOException("C509 RSA subjectPublicKey array must have 2 elements");
				}
				modulus = C509ExtensionValueCodec.ReadBiguint(@in);
				exponent = C509ExtensionValueCodec.ReadBiguint(@in);
			}
			else {
				modulus = C509ExtensionValueCodec.ReadBiguint(@in);
				exponent = BigInteger.ValueOf(65537);
			}
			@in.ExpectEnd();
			keyBytes = C509ExtensionValueCodec.DerEncode(new DerSequence(new Asn1Encodable[] { new DerInteger(modulus), new DerInteger(exponent) }));
		}
		else {
			keyBytes = @in.ReadByteString();
			@in.ExpectEnd();
			if (registryValue != null && C509PublicKeyAlgorithm.IsWeierstrassPoint(registryValue.IntValue())) {
				if (keyBytes.Length < 2) {
					throw new System.IO.IOException("malformed C509 elliptic curve subjectPublicKey");
				}
				int pointType = keyBytes[0] & 0xFF;
				if (pointType == 0xFE || pointType == 0xFD) {
					keyBytes = DecompressPoint(registryValue.IntValue(), pointType == 0xFD, keyBytes);
				}
			}
		}
		try {
			return new SubjectPublicKeyInfo(algorithm.ToX509AlgorithmIdentifier(), keyBytes);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw Exceptions.IoException("malformed C509 subjectPublicKey", e);
		}
	}

	/// <summary>
	/// Expand a point recorded with the 0xfe/0xfd markers of Section 3.2.1 back to the
	/// uncompressed form the DER encoding held.
	/// </summary>
	private static byte[] DecompressPoint(int publicKeyAlgorithm, bool yOdd, byte[] markedPoint) {
		DerObjectIdentifier curveOid = C509PublicKeyAlgorithm.GetCurveOID(publicKeyAlgorithm);
		X9ECParameters curveParameters = ECNamedCurveTable.GetByOid(curveOid);
		if (curveParameters == null) {
			throw new System.IO.IOException("named curve for C509 public key algorithm " + publicKeyAlgorithm + " is not available");
		}
		byte[] compressed = Arrays.Clone(markedPoint);
		compressed[0] = (byte)(yOdd ? 0x03 : 0x02);
		try {
			ECPoint point = curveParameters.Curve.DecodePoint(compressed);
			return point.GetEncoded(false);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw Exceptions.IoException("malformed compressed point in C509 subjectPublicKey", e);
		}
	}

	private C509PublicKeyCodec() {
	}
}
