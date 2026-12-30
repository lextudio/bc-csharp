namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using EccsiKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.EccsiKeyGenerationParameters;
using EccsiPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.EccsiPrivateKeyParameters;
using EccsiPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.EccsiPublicKeyParameters;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * A key pair generator for the ECCSI scheme (Elliptic Curve-based Certificateless Signatures
 * for Identity-based Encryption) as defined in RFC 6507.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc6507">
 *      RFC 6507: Elliptic Curve-Based Certificateless Signatures for Identity-based Encryption (ECCSI)
 *      </a>
 */
public partial class EccsiKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private BigInteger q;

	private ECPoint G;

	private IDigest digest;

	private EccsiKeyGenerationParameters parameters;

	/*
	 * Initializes the key pair generator with the specified parameters.
	 *
	 * @param parameters an instance of {@link ECCSIKeyGenerationParameters} which encapsulates the elliptic
	 *                   curve domain parameters, the digest algorithm, and an associated identifier.
	 */
	public virtual void Init(KeyGenerationParameters parameters) {
		this.parameters = (EccsiKeyGenerationParameters)parameters;
		this.q = this.parameters.GetQ();
		this.G = this.parameters.GetG();
		this.digest = this.parameters.GetDigest();
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("ECCSI", this.parameters.GetN(), null, CryptoServicePurpose.KEYGEN));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		SecureRandom random = parameters.Random;
		this.digest.Reset();
		byte[] id = parameters.GetId();
		ECPoint kpak = parameters.GetKPAK();
		// 1) Choose v, a random (ephemeral) non-zero element of F_q - over all of [1, q-1], whatever the order's size
		BigInteger v = BigIntegers.CreateRandomInRange(BigIntegers.One, q.Subtract(BigIntegers.One), random);
		// 2) Compute PVT = [v]G; v is secret (the SSK derives from it), so use the
		// cache-safe fixed-point comb, not the curve's default wNAF multiplier
		ECPoint pvt = (new FixedPointCombMultiplier()).Multiply(G, v).Normalize();
		// 3) Compute a hash value HS = hash( G || KPAK || ID || PVT ), an N-octet integer;
		byte[] tmp = G.GetEncoded(false);
		digest.BlockUpdate(tmp, 0, tmp.Length);
		tmp = kpak.GetEncoded(false);
		digest.BlockUpdate(tmp, 0, tmp.Length);
		digest.BlockUpdate(id, 0, id.Length);
		tmp = pvt.GetEncoded(false);
		digest.BlockUpdate(tmp, 0, tmp.Length);
		tmp = new byte[digest.GetDigestSize()];
		digest.DoFinal(tmp, 0);
		BigInteger HS = (new BigInteger(1, tmp)).Mod(q);
		// 4) Compute SSK = ( KSAK + HS * v ) modulo q;
		BigInteger ssk = parameters.ComputeSSK(HS.Multiply(v));
		EccsiPublicKeyParameters pub = new EccsiPublicKeyParameters(pvt);
		return new AsymmetricCipherKeyPair(new EccsiPublicKeyParameters(pvt), new EccsiPrivateKeyParameters(ssk, pub));
	}
}
