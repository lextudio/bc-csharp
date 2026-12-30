using System;
using System.Collections.Generic;
using System.Text;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Math.EC {
partial class ECPoint {
	public virtual void EncodeTo(bool compressed, Span<byte> buf) {
		var buf_ = buf.ToArray();
		EncodeTo(compressed, buf_, 0);
		buf_.CopyTo(buf);
	}
}
}
