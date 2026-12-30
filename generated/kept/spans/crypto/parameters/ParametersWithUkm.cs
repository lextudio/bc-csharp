using System;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Parameters {
partial class ParametersWithUkm {
	public ParametersWithUkm(ICipherParameters parameters, ReadOnlySpan<byte> ukm) : this(parameters, ukm.ToArray()) { }
}
}
