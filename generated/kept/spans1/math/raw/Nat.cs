using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Math.Raw {
partial class Nat {
	public static uint MulAddTo(int len, ReadOnlySpan<uint> x, ReadOnlySpan<uint> y, Span<uint> zz) {
		var x_ = x.ToArray();
		var y_ = y.ToArray();
		var zz_ = zz.ToArray();
		var result_ = MulAddTo(len, x_, y_, zz_);
		zz_.CopyTo(zz);
		return result_;
	}
}
}
