namespace Org.BouncyCastle.Crypto.Signers;

using Sharpen;
using LmsContext = Org.BouncyCastle.Crypto.Signers.Lms.LmsContext;

public partial interface ILmsContextBasedSigner {
	LmsContext GenerateLMSContext();

	byte[] GenerateSignature(LmsContext context);

	long GetUsagesRemaining();
}
