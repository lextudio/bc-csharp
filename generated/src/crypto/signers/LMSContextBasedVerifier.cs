namespace Org.BouncyCastle.Crypto.Signers;

using Sharpen;
using LmsContext = Org.BouncyCastle.Crypto.Signers.Lms.LmsContext;

public partial interface ILmsContextBasedVerifier {
	LmsContext GenerateLMSContext(byte[] signature);

	bool Verify(LmsContext context);
}
