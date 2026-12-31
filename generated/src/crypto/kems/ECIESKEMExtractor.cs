namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using IDerivationFunction = Org.BouncyCastle.Crypto.IDerivationFunction;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;

/// <summary>The ECIES Key Encapsulation Mechanism (ECIES-KEM) from ISO 18033-2.</summary>
public partial class EcieskemExtractor : IEncapsulatedSecretExtractor {
	private readonly ECPrivateKeyParameters decKey;

	private int keyLen;

	private IDerivationFunction kdf;

	private bool CofactorMode;

	private bool OldCofactorMode;

	private bool SingleHashMode;

	/// <summary>Set up the ECIES-KEM.</summary>
	/// <param name="decKey">the decryption key.</param>
	/// <param name="keyLen">length in bytes of key to generate.</param>
	/// <param name="kdf">the key derivation function to be used.</param>
	public EcieskemExtractor(ECPrivateKeyParameters decKey, int keyLen, IDerivationFunction kdf) {
		this.decKey = decKey;
		this.keyLen = keyLen;
		this.kdf = kdf;
		this.CofactorMode = false;
		this.OldCofactorMode = false;
		this.SingleHashMode = false;
	}

	/// <summary>Set up the ECIES-KEM.</summary>
	/// <param name="decKey">the decryption key.</param>
	/// <param name="keyLen">length in bytes of key to generate.</param>
	/// <param name="kdf">the key derivation function to be used.</param>
	/// <param name="cofactorMode">if true use the new cofactor ECDH.</param>
	/// <param name="oldCofactorMode">if true use the old cofactor ECDH.</param>
	/// <param name="singleHashMode">if true use single hash mode.</param>
	public EcieskemExtractor(ECPrivateKeyParameters decKey, int keyLen, IDerivationFunction kdf, bool cofactorMode, bool oldCofactorMode, bool singleHashMode) {
		this.decKey = decKey;
		this.keyLen = keyLen;
		this.kdf = kdf;
		// If both cofactorMode and oldCofactorMode are set to true
		// then the implementation will use the new cofactor ECDH
		this.CofactorMode = cofactorMode;
		// https://www.shoup.net/iso/std4.pdf, Page 34.
		if (cofactorMode) {
			this.OldCofactorMode = false;
		}
		else {
			this.OldCofactorMode = oldCofactorMode;
		}
		this.SingleHashMode = singleHashMode;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("ECIESKem", ConstraintUtils.BitsOfSecurityFor(this.decKey.Parameters.Curve), decKey, CryptoServicePurpose.Decryption));
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		ECPrivateKeyParameters ecPrivKey = this.decKey;
		ECDomainParameters ecParams = ecPrivKey.Parameters;
		ECCurve curve = ecParams.Curve;
		BigInteger n = ecParams.N;
		BigInteger h = ecParams.H;
		// Decode the ephemeral public key
		// Compute the static-ephemeral key agreement
		ECPoint gHat = curve.DecodePoint(encapsulation);
		if ((CofactorMode) || (OldCofactorMode)) {
			gHat = gHat.Multiply(h);
		}
		BigInteger xHat = ecPrivKey.D;
		if (CofactorMode) {
			xHat = xHat.Multiply(ecParams.HInv).Mod(n);
		}
		// xHat derives from the private key: constant-time multiplier
		ECPoint hTilde = ECAlgorithms.MultiplySecret(gHat, xHat, n).Normalize();
		// Implicit rejection: an infinity hTilde (e.g. a 0x00 encapsulation,
		// or a low-order ephemeral) yields an all-zero key rather than
		// throwing, so the rejection path is indistinguishable to the caller
		// from a valid encapsulation under the wrong private key.
		if (hTilde.IsInfinity) {
			return new byte[keyLen];
		}
		// Encode the shared secret value
		byte[] PEH = hTilde.AffineXCoord.Encoded;
		return EcieskemGenerator.DeriveKey(SingleHashMode, kdf, keyLen, encapsulation, PEH);
	}

	public virtual int EncapsulationLength {
		get {
			return decKey.Parameters.Curve.GetAffinePointEncodingLength(false);
		}
	}
}
