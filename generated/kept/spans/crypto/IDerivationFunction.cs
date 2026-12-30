using System;
namespace Org.BouncyCastle.Crypto {
partial interface IDerivationFunction {
	int GenerateBytes(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = GenerateBytes(output_, 0, output.Length);
		output_.CopyTo(output);
		return result_;
	}
}
}
