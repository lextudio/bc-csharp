namespace Org.BouncyCastle.Crypto;

using Sharpen;

public partial interface IRawAgreement {
	void Init(ICipherParameters parameters);

	int AgreementSize { get; }

	void CalculateAgreement(ICipherParameters publicKey, byte[] buf, int off);
}
