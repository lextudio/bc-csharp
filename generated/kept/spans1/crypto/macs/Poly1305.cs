using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
namespace Org.BouncyCastle.Crypto.Macs {
partial class Poly1305 {
	private void SetKey(ReadOnlySpan<byte> key, byte[] nonce) {
		var key_ = key.ToArray();
		SetKey(key_, nonce);
	}
	public void BlockUpdate(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		BlockUpdate(input_, 0, input.Length);
	}
	public int DoFinal(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = DoFinal(output_, 0);
		output_.CopyTo(output);
		return result_;
	}
}
}
