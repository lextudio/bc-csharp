namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;

public partial interface ILmsContextBasedSigner {
	LmsContext GenerateLmsContext();

	byte[] GenerateSignature(LmsContext context);

	long UsagesRemaining { get; }
}
