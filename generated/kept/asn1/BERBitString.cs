using System;

namespace Org.BouncyCastle.Asn1
{
    partial class BerBitString
    {
        /// <summary>Create a BER bit string by concatenating the bit strings in a sequence.</summary>
        /// <param name="seq">The sequence of bit strings.</param>
        /// <returns>The new bit string.</returns>
        public static BerBitString FromSequence(Asn1Sequence seq)
        {
            return new BerBitString(seq.MapElements(GetInstance));
        }

        /// <summary>Create a new <see cref="BerBitString"/>.</summary>
        /// <param name="data">The data.</param>
        public BerBitString(ReadOnlySpan<byte> data)
            : this(data, 0)
        {
        }
    }
}
