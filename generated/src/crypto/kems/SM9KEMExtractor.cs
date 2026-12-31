namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Fp12 = Org.BouncyCastle.Math.EC.Sm9.Fp12;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;
using Sm9Curve = Org.BouncyCastle.Math.EC.Sm9.Sm9Curve;
using Sm9EncPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Sm9EncPrivateKeyParameters;
using Sm9Engine = Org.BouncyCastle.Crypto.Engines.Sm9Engine;
using Sm9Pairing = Org.BouncyCastle.Math.EC.Sm9.Sm9Pairing;
using Sm9Sm3 = Org.BouncyCastle.Crypto.Generators.Sm9Sm3;

/// <summary>
/// SM9 key encapsulation mechanism - decapsulation side (GM/T 0044.4-2016, clause 6).
/// Recovers the shared key K from the encapsulation C using the user's private
/// key de: w' = e(C, de), K = KDF(C || w' || ID, klen).
/// </summary>
/// <remarks>
/// Usage warning: an identity's encryption key should be used for this mechanism
/// or for public-key encryption (<see cref="Sm9Engine"/>), but
/// not for both. Where a deployment needs both functions for one identity, the KGC
/// publishes a separate hid for each - as it already does for the key exchange - so that
/// the two user keys are distinct. That is the arrangement the exchange-versus-KEM
/// separation the constructor requires below already follows. The constructor also refuses a
/// key declared for decryption, and one that has been used for it - see
/// <see cref="Sm9EncPrivateKeyParameters.RecordUsage"/>.
/// </remarks>
public partial class Sm9kemExtractor : IEncapsulatedSecretExtractor {
	private readonly Sm9EncPrivateKeyParameters key;

	private readonly int keyLenBits;

	public Sm9kemExtractor(Sm9EncPrivateKeyParameters key, int keyLenBits) {
		if (keyLenBits <= 0) {
			// match SM9KEMGenerator: a non-positive length has no KDF output
			throw new System.ArgumentException("keyLenBits must be positive");
		}
		if ((keyLenBits % 8) != 0) {
			// the key comes back as bytes and the KDF answers only a whole number of them;
			// a request that is not one would otherwise fail inside the operation, after
			// the pairing has been paid for, rather than here where the length is chosen
			throw new System.ArgumentException("keyLenBits must be a whole number of bytes");
		}
		if (key.IsExchangeKey) {
			// keep the exchange and KEM usages on separate keys - a shared key
			// would give any exchange peer a pairing oracle on de
			throw new System.ArgumentException("SM9 KEM decapsulation requires an encryption user key, not a key-exchange key");
		}
		// a key is held to the first of the KEM and decryption it is used for
		key.RecordUsage(Sm9EncPrivateKeyParameters.UsageKem);
		this.key = key;
		this.keyLenBits = keyLenBits;
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		if (encapsulation.Length != EncapsulationLength) {
			throw new System.ArgumentException("invalid SM9 KEM encapsulation");
		}
		ECPoint c;
		try {
			c = Sm9Curve.G1FromBytes(encapsulation, 0);
		}
		catch (System.ArgumentException e) {
			// a coordinate at or above q is not a field element, and the field's own message
			// names an internal class - the same translation SM9Engine.decrypt makes for the
			// identical decode, which was not mirrored here
			throw new System.ArgumentException("invalid SM9 KEM encapsulation");
		}
		if (c.IsInfinity || !c.IsValid) {
			throw new System.ArgumentException("invalid SM9 KEM encapsulation");
		}
		Fp12 w = Sm9Pairing.Pairing(c, key.PrivatePoint);
		byte[] encap = Sm9Curve.G1ToBytes(c);
		// taken before w is serialised, as SM9Engine and SM9KeyExchange take it: getIdentity()
		// throws for a key destroyed meanwhile, which would leave the array below unerased
		byte[] identity = key.Identity;
		// w is the secret K is derived from, so the array it is serialised into and the KDF input
		// built from it are erased once the KDF has read them. K itself is returned to the caller.
		byte[] wb = Sm9Pairing.ToBytes(w);
		byte[] z = Arrays.Concatenate(encap, wb, identity);
		byte[] k;
		try {
			k = Sm9Sm3.Kdf(z, keyLenBits);
		}
		finally {
			Arrays.Clear(z);
			Arrays.Clear(wb);
		}
		// GM/T 0044.4-2016 6.2.1 B3: an all-zero K' is reported as an error and the decapsulation
		// exits. Note the asymmetry with encapsulation, where 6.1.1 A6 redraws r and tries again -
		// the receiver has no r to redraw, so it can only reject.
		if (Arrays.AreAllZeroes(k, 0, k.Length)) {
			throw new System.ArgumentException("SM9 key derivation produced an all-zero key");
		}
		return k;
	}

	public virtual int EncapsulationLength {
		get {
			return Sm9kemGenerator.EncapsulationLength;
		}
	}
}
