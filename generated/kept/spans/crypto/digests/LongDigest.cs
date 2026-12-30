using System;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Digests {
partial class LongDigest {
	public virtual int DoFinal(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = DoFinal(output_, 0);
		output_.CopyTo(output);
		return result_;
	}
}
}
