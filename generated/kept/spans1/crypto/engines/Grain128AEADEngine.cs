using System;
using System.Diagnostics;
using System.IO;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Engines {
partial class Grain128AeadEngine {
	private void ProcessBufferDecrypt(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		ProcessBufferDecrypt(input_, 0, output_, 0);
		output_.CopyTo(output);
	}
	private void ProcessBufferEncrypt(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		ProcessBufferEncrypt(input_, 0, output_, 0);
		output_.CopyTo(output);
	}
}
}
