namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using IBasicAgreement = Org.BouncyCastle.Crypto.IBasicAgreement;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IRawAgreement = Org.BouncyCastle.Crypto.IRawAgreement;
using X25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters;
using X448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PrivateKeyParameters;

/// <summary>
/// Key agreement using X25519 or X448. Same as Weierstrauss curve based ECDH,
/// except this uses the U-coordinate while ECDH uses the X-coordinate.
/// </summary>
public partial class XdhBasicAgreement : IBasicAgreement {
	private AsymmetricKeyParameter key;

	private IRawAgreement agreement;

	private int fieldSize = 0;

	public XdhBasicAgreement() {
	}

	public virtual void Init(ICipherParameters key) {
		if (key is X25519PrivateKeyParameters) {
			this.fieldSize = 32;
			this.agreement = new X25519Agreement();
		}
		else if (key is X448PrivateKeyParameters) {
			this.fieldSize = 56;
			this.agreement = new X448Agreement();
		}
		else {
			throw new System.ArgumentException("key is neither X25519 nor X448");
		}
		this.key = (AsymmetricKeyParameter)key;
		agreement.Init(key);
	}

	public virtual int FieldSize {
		get {
			return fieldSize;
		}
	}

	public virtual BigInteger CalculateAgreement(ICipherParameters pubKey) {
		byte[] Z = new byte[fieldSize];
		agreement.CalculateAgreement(pubKey, Z, 0);
		return new BigInteger(1, Z);
	}
}
