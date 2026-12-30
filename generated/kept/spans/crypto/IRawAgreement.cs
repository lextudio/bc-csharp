using System;
namespace Org.BouncyCastle.Crypto {
partial interface IRawAgreement {
	void CalculateAgreement(ICipherParameters publicKey, Span<byte> output) {
		var output_ = output.ToArray();
		CalculateAgreement(publicKey, output_, 0);
		output_.CopyTo(output);
	}
}
}
