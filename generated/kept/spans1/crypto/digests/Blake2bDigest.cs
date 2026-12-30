using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Digests {
partial class Blake2bDigest {
	public int DoFinal(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = DoFinal(output_, 0);
		output_.CopyTo(output);
		return result_;
	}
	private void Compress(ReadOnlySpan<byte> message) {
		var message_ = message.ToArray();
		Compress(message_, 0);
	}
}
}
