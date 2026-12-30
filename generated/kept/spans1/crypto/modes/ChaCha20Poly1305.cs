using System;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Modes {
partial class ChaCha20Poly1305 {
	public virtual void ProcessAadBytes(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		ProcessAadBytes(input_, 0, input.Length);
	}
	public virtual int ProcessByte(byte input, Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = ProcessByte(input, output_, 0);
		output_.CopyTo(output);
		return result_;
	}
	public virtual int ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		var result_ = ProcessBytes(input_, 0, input.Length, output_, 0);
		output_.CopyTo(output);
		return result_;
	}
	public virtual int DoFinal(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = DoFinal(output_, 0);
		output_.CopyTo(output);
		return result_;
	}
}
}
