using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
namespace Org.BouncyCastle.Crypto.Engines {
partial class CamelliaLightEngine {
	private int ProcessBlock128(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		var result_ = ProcessBlock128(input_, 0, output_, 0);
		output_.CopyTo(output);
		return result_;
	}
	private int ProcessBlock192or256(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		var result_ = ProcessBlock192or256(input_, 0, output_, 0);
		output_.CopyTo(output);
		return result_;
	}
	public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		var result_ = ProcessBlock(input_, 0, output_, 0);
		output_.CopyTo(output);
		return result_;
	}
}
}
