namespace Org.BouncyCastle.Crypto;

using Sharpen;

public partial interface IStagedAgreement : IBasicAgreement {
	AsymmetricKeyParameter CalculateStage(ICipherParameters pubKey);
}
