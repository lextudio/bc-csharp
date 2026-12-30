using System;
namespace Org.BouncyCastle.Crypto {
partial interface IXof {
	int OutputFinal(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = OutputFinal(output_, 0, output.Length);
		output_.CopyTo(output);
		return result_;
	}
	int Output(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = Output(output_, 0, output.Length);
		output_.CopyTo(output);
		return result_;
	}
}
}
