using System;
using System.Diagnostics;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Digests {
partial class ShakeDigest {
	public virtual int Output(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = Output(output_, 0, output.Length);
		output_.CopyTo(output);
		return result_;
	}
}
}
