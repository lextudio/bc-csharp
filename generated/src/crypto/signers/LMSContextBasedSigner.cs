namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Sharpen;

public partial interface ILmsContextBasedSigner {
	LmsContext GenerateLmsContext();

	byte[] GenerateSignature(LmsContext context);

	long GetUsagesRemaining();
}
