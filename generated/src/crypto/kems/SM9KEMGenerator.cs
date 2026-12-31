namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Fp12 = Org.BouncyCastle.Math.EC.Sm9.Fp12;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sm9Curve = Org.BouncyCastle.Math.EC.Sm9.Sm9Curve;
using Sm9EncMasterPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Sm9EncMasterPrivateKeyParameters;
using Sm9EncMasterPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Sm9EncMasterPublicKeyParameters;
using Sm9EncPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Sm9EncPublicKeyParameters;
using Sm9Engine = Org.BouncyCastle.Crypto.Engines.Sm9Engine;
using Sm9Pairing = Org.BouncyCastle.Math.EC.Sm9.Sm9Pairing;
using Sm9Sm3 = Org.BouncyCastle.Crypto.Generators.Sm9Sm3;

/// <summary>
/// SM9 key encapsulation mechanism - encapsulation side (GM/T 0044.4-2016, clause 6).
/// Given a recipient identity and the encryption master public key, produces a
/// shared key K and its encapsulation C = [r]Q_B (a G1 point, encoded x||y).
/// </summary>
/// <remarks>
/// Usage warning: an identity's encryption key should be used for this mechanism
/// or for public-key encryption (<see cref="Sm9Engine"/>), but
/// not for both. A deployment needing both has its KGC publish a separate hid for each
/// function, as it already does for the key exchange, so that the two keys are distinct.
/// </remarks>
public partial class Sm9kemGenerator : IEncapsulatedSecretGenerator {
	/// <summary>
	/// Draws of r allowed for one encapsulation. A draw is discarded when it falls outside [1, N-1],
	/// which a draw of N's bit length does with probability under 0.29, or when the derived key comes
	/// out all zero, the standard's own retry, with probability 2^-klen. Needing this many draws in a
	/// row has a probability below 2^-220, so reaching it means the random source is not producing
	/// usable values rather than that the draws were unlucky.
	/// </summary>
	private const int MAX_REDRAWS = 128;

	/// <summary>
	/// The length in bytes of an SM9 KEM encapsulation: C = [r]Q_B, a G1 point written as x || y.
	/// The one value both the generator's and the extractor's sides report, so the two cannot drift.
	/// </summary>
	public const int EncapsulationLength = 64;

	private readonly int keyLenBits;

	private readonly SecureRandom random;

	public Sm9kemGenerator(int keyLenBits, SecureRandom random) {
		if (keyLenBits <= 0) {
			// a non-positive length gives the KDF nothing to produce, so the
			// all-zero retry check would hold vacuously and never terminate
			throw new System.ArgumentException("keyLenBits must be positive");
		}
		if ((keyLenBits % 8) != 0) {
			// the key comes back as bytes and the KDF answers only a whole number of them;
			// a request that is not one would otherwise fail inside the operation, after
			// the ephemeral has been drawn, rather than here where the length is chosen
			throw new System.ArgumentException("keyLenBits must be a whole number of bytes");
		}
		this.keyLenBits = keyLenBits;
		this.random = random;
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		if (!(recipientKey is Sm9EncPublicKeyParameters)) {
			throw new System.ArgumentException("SM9 KEM encapsulation requires an SM9EncPublicKeyParameters recipient key");
		}
		Sm9EncPublicKeyParameters rk = (Sm9EncPublicKeyParameters)recipientKey;
		if (rk.GetHid() == Sm9EncMasterPrivateKeyParameters.HidExchange) {
			// the extractor's refusal of a key-exchange key, made where the sender can see it: no
			// decapsulation key can be derived under the exchange's hid, so a key encapsulated to
			// a recipient key formed under it could never be recovered, and the mistake only
			// showed once the recipient tried
			throw new System.ArgumentException("SM9 KEM encapsulation requires an encryption recipient key, not a key-exchange key under HID_EXCHANGE (0x02)");
		}
		Sm9EncMasterPublicKeyParameters master = rk.GetMasterPublicKey();
		byte[] identity = rk.GetIdentity();
		Fp12 g = master.PairingWithP2();
		SecureRandom rand = CryptoServicesRegistrar.GetSecureRandom(random);
		BigInteger n = Sm9Curve.N;
		for (int attempt = 0; ; ++attempt) {
			if (attempt == MAX_REDRAWS) {
				// GM/T 0044.4 6.1.1 A6 redraws r on an all-zero K and does not bound the redraws,
				// because each is independent with probability 2^-klen. A source that yields nothing
				// usable - only zeros, say - would make the loop spin rather than fail, so it is
				// bounded: reaching this many draws is not a chance event.
				throw new System.InvalidOperationException("SM9 encapsulation could not draw a usable ephemeral");
			}
			// A1: r in [1, N-1], drawn and range-checked here rather than by
			// BigIntegers.createRandomInRange, which after a thousand draws out of range falls back
			// to one that cannot fail - for a source that yields only zeros, r = 1
			BigInteger r = BigIntegers.CreateRandomBigInteger(n.BitLength(), rand);
			if (r.Signum() == 0 || r.CompareTo(n) >= 0) {
				continue;
			}
			// C = [r]Q_B, formed without forming Q_B - see multiplyRecipientPoint, which refuses an
			// identity whose Q_B is the point at infinity as recipientPoint does
			ECPoint c = master.MultiplyRecipientPoint(identity, rk.GetHid(), r);
			Fp12 w = g.PowSecureFixedBase(r);
			byte[] encap = Sm9Curve.G1ToBytes(c);
			// w is the secret K is derived from, so the array it is serialised into and the KDF input
			// built from it are erased once the KDF has read them. K itself goes to the caller, who
			// can erase it through the result's destroy().
			byte[] wb = Sm9Pairing.ToBytes(w);
			byte[] z = Arrays.Concatenate(encap, wb, identity);
			byte[] key;
			try {
				key = Sm9Sm3.Kdf(z, keyLenBits);
			}
			finally {
				Arrays.Clear(z);
				Arrays.Clear(wb);
			}
			if (!Arrays.AreAllZeroes(key, 0, key.Length)) {
				return new SecretWithEncapsulationImpl(key, encap);
			}
		}
	}
}
