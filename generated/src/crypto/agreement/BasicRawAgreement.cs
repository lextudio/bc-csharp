namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using IBasicAgreement = Org.BouncyCastle.Crypto.IBasicAgreement;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IRawAgreement = Org.BouncyCastle.Crypto.IRawAgreement;

public sealed partial class BasicRawAgreement : IRawAgreement {
	public readonly IBasicAgreement basicAgreement;

	public BasicRawAgreement(IBasicAgreement basicAgreement) {
		if (basicAgreement == null) {
			throw new System.ArgumentNullException(null, "'basicAgreement' cannot be null");
		}
		this.basicAgreement = basicAgreement;
	}

	public void Init(ICipherParameters parameters) {
		basicAgreement.Init(parameters);
	}

	public int AgreementSize {
		get {
			return basicAgreement.GetFieldSize();
		}
	}

	public void CalculateAgreement(ICipherParameters publicKey, byte[] buf, int off) {
		BigInteger z = basicAgreement.CalculateAgreement(publicKey);
		BigIntegers.AsUnsignedByteArray(z, buf, off, AgreementSize);
	}
}
