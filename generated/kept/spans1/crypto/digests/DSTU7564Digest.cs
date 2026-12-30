using System;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Digests {
partial class Dstu7564Digest {
	public virtual int DoFinal(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = DoFinal(output_, 0);
		output_.CopyTo(output);
		return result_;
	}
	protected virtual void ProcessBlock(ReadOnlySpan<byte> input) {
		var input_ = input.ToArray();
		ProcessBlock(input_, 0);
	}
}
}
