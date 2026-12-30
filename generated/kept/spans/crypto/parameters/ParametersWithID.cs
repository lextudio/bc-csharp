using System;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Parameters {
partial class ParametersWithID {
	public ParametersWithID(ICipherParameters parameters, ReadOnlySpan<byte> id) : this(parameters, id.ToArray()) { }
}
}
