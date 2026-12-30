namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Sharpen;

public partial interface ILmsContextBasedVerifier {
	LmsContext GenerateLmsContext(byte[] signature);

	bool Verify(LmsContext context);
}
