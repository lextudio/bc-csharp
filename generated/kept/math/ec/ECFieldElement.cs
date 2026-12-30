using System;
using System.Diagnostics;

using Org.BouncyCastle.Math.BinPoly;
using Org.BouncyCastle.Math.Raw;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC
{
    partial class ECFieldElement
    {

        /// <inheritdoc/>
        public override bool Equals(object obj) => Equals(obj as ECFieldElement);

        /// <summary>Determine whether this element is equal to another.</summary>
        /// <param name="other">The element to compare with.</param>
        /// <returns>true if the elements are equal, false otherwise.</returns>
        public virtual bool Equals(ECFieldElement other)
        {
            if (this == other)
                return true;

            return other != null
                && ToBigInteger().Equals(other.ToBigInteger());
        }

        /// <inheritdoc/>
        public override int GetHashCode() => ToBigInteger().GetHashCode();

        /// <summary>Write the fixed-length encoding of this element.</summary>
        /// <param name="buf">The buffer to write to.</param>
        public virtual void EncodeTo(Span<byte> buf) =>
            BigIntegers.AsUnsignedByteArray(ToBigInteger(), buf[..GetEncodedLength()]);
    }
    partial class FpFieldElement
    {

        /// <summary>Determine whether this element is equal to another.</summary>
        /// <param name="other">The element to compare with.</param>
        /// <returns>true if the elements are equal, false otherwise.</returns>
        public virtual bool Equals(FpFieldElement other)
        {
            if (this == other)
                return true;

            return other != null
                && q.Equals(other.q)
                && x.Equals(other.x);
        }
    }
}
