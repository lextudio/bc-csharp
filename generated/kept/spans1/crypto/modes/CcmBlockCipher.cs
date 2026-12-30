using System;
using System.IO;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Modes {
partial class CcmBlockCipher {
	public virtual int DoFinal(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = DoFinal(output_, 0);
		output_.CopyTo(output);
		return result_;
	}
}
}
