namespace Org.BouncyCastle.Crypto.Utilities;

using Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using HssPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.HssPrivateKeyParameters;
using HssPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.HssPublicKeyParameters;
using LmsPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.LmsPrivateKeyParameters;
using LmsPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.LmsPublicKeyParameters;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;
using PrivateKeyInfo = Org.BouncyCastle.Asn1.Pkcs.PrivateKeyInfo;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;

/*
 * The LMS / HSS (RFC 8554) half of the key factories in this package, held apart from them so that
 * the distributions which exclude LMS - the jdk1.4 and jdk1.3 Ant builds - can replace this one
 * class rather than fork four factories. Every method answers null for a key or a key info that is
 * not LMS / HSS, which is what lets the callers fall through to their own unrecognised-algorithm
 * handling; the jdk1.4 twin answers null unconditionally.
 * <p>
 * <b>Keep the jdk1.4 twin (core/src/main/jdk1.4) in step with this class:</b> a method added
 * here and not there breaks the jdk1.4 and jdk1.3 Ant builds.
 */
internal partial class LmsKeyUtil {
	private LmsKeyUtil() {
	}

	/*
	 * The SubjectPublicKeyInfo for an LMS or HSS public key, or null if the key is neither.
	 */
	internal static SubjectPublicKeyInfo CreateSubjectPublicKeyInfo(AsymmetricKeyParameter publicKey) {
		AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(PkcsObjectIdentifiers.IdAlgHssLmsHashsig);
		if (publicKey is LmsPublicKeyParameters) {
			LmsPublicKeyParameters @params = (LmsPublicKeyParameters)publicKey;
			byte[] encoding = Arrays.Concatenate(Pack.IntToBigEndian(1), @params.GetEncoded());
			return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
		}
		if (publicKey is HssPublicKeyParameters) {
			HssPublicKeyParameters @params = (HssPublicKeyParameters)publicKey;
			byte[] encoding = Arrays.Concatenate(Pack.IntToBigEndian(@params.GetL()), @params.GetLMSPublicKey().GetEncoded());
			return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
		}
		return null;
	}

	/*
	 * The PrivateKeyInfo for an LMS or HSS private key, or null if the key is neither.
	 */
	internal static PrivateKeyInfo CreatePrivateKeyInfo(AsymmetricKeyParameter privateKey, Asn1Set attributes) {
		AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(PkcsObjectIdentifiers.IdAlgHssLmsHashsig);
		if (privateKey is LmsPrivateKeyParameters) {
			LmsPrivateKeyParameters @params = (LmsPrivateKeyParameters)privateKey;
			byte[] encoding = Arrays.Concatenate(Pack.IntToBigEndian(1), @params.GetEncoded());
			byte[] pubEncoding = Arrays.Concatenate(Pack.IntToBigEndian(1), @params.GetPublicKey().GetEncoded());
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes, pubEncoding);
		}
		if (privateKey is HssPrivateKeyParameters) {
			HssPrivateKeyParameters @params = (HssPrivateKeyParameters)privateKey;
			byte[] encoding = Arrays.Concatenate(Pack.IntToBigEndian(@params.GetL()), @params.GetEncoded());
			byte[] pubEncoding = Arrays.Concatenate(Pack.IntToBigEndian(@params.GetL()), @params.GetPublicKey().GetLMSPublicKey().GetEncoded());
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes, pubEncoding);
		}
		return null;
	}

	/*
	 * The public key parameters for an HSS/LMS SubjectPublicKeyInfo. Only called for the
	 * id-alg-hss-lms-hashsig algorithm, so this never answers null in the base tree.
	 */
	internal static AsymmetricKeyParameter CreatePublicKey(SubjectPublicKeyInfo keyInfo) {
		byte[] keyEnc = keyInfo.PublicKey.GetOctets();
		Asn1Object data = Utils.ParseData(keyEnc);
		if (data is Asn1OctetString) {
			return HssPublicKeyParameters.GetInstance(Asn1OctetString.GetInstance(data).GetOctets());
		}
		return HssPublicKeyParameters.GetInstance(keyEnc);
	}

	/*
	 * The private key parameters for an HSS/LMS PrivateKeyInfo, or null when this distribution has
	 * no LMS support. The 4-byte prefix skipped here is the RFC 8554 level count.
	 */
	internal static AsymmetricKeyParameter CreatePrivateKey(PrivateKeyInfo keyInfo) {
		byte[] keyEnc = Utils.ParseOctetString(keyInfo.PrivateKey, 64).GetOctets();
		DerBitString pubKey = keyInfo.PublicKeyData;
		if (pubKey != null) {
			return HssPrivateKeyParameters.GetInstance(Arrays.CopyOfRange(keyEnc, 4, keyEnc.Length), pubKey.GetOctets());
		}
		return HssPrivateKeyParameters.GetInstance(Arrays.CopyOfRange(keyEnc, 4, keyEnc.Length));
	}
}
