using System;
using Org.BouncyCastle.Crypto.Parameters;
namespace Org.BouncyCastle.Crypto.Modes {
partial interface IAeadCipher {
	void ProcessAadBytes(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		ProcessAadBytes(input_, 0, input.Length);
	}
	int ProcessByte(byte input, Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = ProcessByte(input, output_, 0);
		output_.CopyTo(output);
		return result_;
	}
	int ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		var result_ = ProcessBytes(input_, 0, input.Length, output_, 0);
		output_.CopyTo(output);
		return result_;
	}
	int DoFinal(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = DoFinal(output_, 0);
		output_.CopyTo(output);
		return result_;
	}
}
}
