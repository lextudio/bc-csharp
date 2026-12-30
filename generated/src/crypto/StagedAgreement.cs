namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface IStagedAgreement : IBasicAgreement {
	AsymmetricKeyParameter CalculateStage(ICipherParameters pubKey);
}
