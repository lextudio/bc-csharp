using System;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Parameters {
partial class ParametersWithSBox {
	public ParametersWithSBox(ICipherParameters parameters, ReadOnlySpan<byte> sBox) : this(parameters, sBox.ToArray()) { }
}
}
