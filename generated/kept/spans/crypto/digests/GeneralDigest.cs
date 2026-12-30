using System;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Digests {
partial class GeneralDigest {
	internal virtual void ProcessWord(ReadOnlySpan<byte> word) {
		var word_ = word.ToArray();
		ProcessWord(word_, 0);
	}
	public virtual int DoFinal(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = DoFinal(output_, 0);
		output_.CopyTo(output);
		return result_;
	}
}
}
