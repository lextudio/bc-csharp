namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DHParameters = Org.BouncyCastle.Crypto.Parameters.DHParameters;
using DHPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPrivateKeyParameters;
using DHPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPublicKeyParameters;
using DhmqvPrivateParameters = Org.BouncyCastle.Crypto.Parameters.DhmqvPrivateParameters;
using DhmqvPublicParameters = Org.BouncyCastle.Crypto.Parameters.DhmqvPublicParameters;
using IBasicAgreement = Org.BouncyCastle.Crypto.IBasicAgreement;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class MqvBasicAgreement : IBasicAgreement {
	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private SecureRandom random;

	internal DhmqvPrivateParameters privParams;

	public virtual void Init(ICipherParameters key) {
		if (key is ParametersWithRandom) {
			ParametersWithRandom rParam = (ParametersWithRandom)key;
			this.privParams = (DhmqvPrivateParameters)rParam.Parameters;
			this.random = CryptoServicesRegistrar.GetSecureRandom(rParam.Random);
		}
		else {
			this.privParams = (DhmqvPrivateParameters)key;
			this.random = CryptoServicesRegistrar.SecureRandom;
		}
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("MQV", this.privParams.StaticPrivateKey));
	}

	public virtual int FieldSize {
		get {
			return (privParams.StaticPrivateKey.Parameters.P.BitLength() + 7) / 8;
		}
	}

	public virtual BigInteger CalculateAgreement(ICipherParameters pubKey) {
		DhmqvPublicParameters pubParams = (DhmqvPublicParameters)pubKey;
		DHPrivateKeyParameters staticPrivateKey = privParams.StaticPrivateKey;
		if (!privParams.StaticPrivateKey.Parameters.Equals(pubParams.StaticPublicKey.Parameters)) {
			throw new System.InvalidOperationException("MQV public key components have wrong domain parameters");
		}
		if (privParams.StaticPrivateKey.Parameters.Q == null) {
			throw new System.InvalidOperationException("MQV key domain parameters do not have Q set");
		}
		BigInteger agreement = CalculateDHMQVAgreement(staticPrivateKey.Parameters, staticPrivateKey, pubParams.StaticPublicKey, privParams.EphemeralPrivateKey, privParams.EphemeralPublicKey, pubParams.GetEphemeralPublicKey());
		if (agreement.Equals(ONE)) {
			throw new System.InvalidOperationException("1 is not a valid agreement value for MQV");
		}
		return agreement;
	}

	private BigInteger CalculateDHMQVAgreement(DHParameters parameters, DHPrivateKeyParameters xA, DHPublicKeyParameters yB, DHPrivateKeyParameters rA, DHPublicKeyParameters tA, DHPublicKeyParameters tB) {
		BigInteger q = parameters.Q;
		int w = (q.BitLength() + 1) / 2;
		BigInteger twoW = BigInteger.ValueOf(2).Pow(w);
		BigInteger TA = tA.Y.Mod(twoW).Add(twoW);
		BigInteger SA = rA.X.Add(TA.Multiply(xA.X)).Mod(q);
		BigInteger TB = tB.Y.Mod(twoW).Add(twoW);
		// SA carries the static private key, and the base below is built entirely from values the
		// other party supplied, so the exponent is blinded before the variable-time modPow sees it.
		// TB is derived from a public value and is left alone.
		//
		// A multiple of q is sound here, rather than of p-1, because every value in that base has
		// been checked to lie in the order-q subgroup before it arrives: calculateAgreement requires
		// q to be present and the peer's static parameters to equal ours, DHMQVPublicParameters
		// requires the peer's two public keys to share domain parameters, and
		// DHPublicKeyParameters rejects a y outside the subgroup whenever q is present. A product of
		// subgroup elements is a subgroup element, so base^q = 1. q also keeps the exponent the size
		// of SA, which is already reduced mod q - blinding with p-1 would grow it to the size of p.
		BigInteger blindedSA = BigIntegers.CreateBlindedExponent(SA, q, random);
		BigInteger Z = tB.Y.Multiply(yB.Y.ModPow(TB, parameters.P)).ModPow(blindedSA, parameters.P);
		return Z;
	}
}
