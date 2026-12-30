using System;
using System.Collections.Generic;

using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Asn1
{
    partial class DerSequence
    {

        /// <summary>
        /// Create a <see cref="DerSequence"/> holding the elements of all the given sequences, in order.
        /// </summary>
        /// <param name="sequences">The sequences to concatenate, or null.</param>
        /// <returns>The concatenated <see cref="DerSequence"/>.</returns>
        public static DerSequence Concatenate(params Asn1Sequence[] sequences)
        {
            if (sequences == null)
                return Empty;

            switch (sequences.Length)
            {
            case 0:
                return Empty;
            case 1:
                return FromSequence(sequences[0]);
            default:
                return WithElements(ConcatenateElements(sequences));
            }
        }

        /// <summary>Create a <see cref="DerSequence"/> with the elements of another sequence.</summary>
        /// <param name="sequence">The sequence.</param>
        /// <returns>The new <see cref="DerSequence"/>, or the argument itself if it is already of this type.</returns>
        public static DerSequence FromSequence(Asn1Sequence sequence)
        {
            if (sequence is DerSequence derSequence)
                return derSequence;

            return WithElements(sequence.elements);
        }

        /// <summary>Create a <see cref="DerSequence"/> by applying a function to each element of the source.</summary>
        /// <param name="sequence">The source sequence.</param>
        /// <param name="func">The function to apply to each element.</param>
        /// <returns>The new <see cref="DerSequence"/>.</returns>
        public static DerSequence Map(Asn1Sequence sequence, Func<Asn1Encodable, Asn1Encodable> func)
        {
            return sequence.Count < 1 ? Empty : new DerSequence(sequence.MapElements(func), clone: false);
        }

        internal static DerSequence WithElements(Asn1Encodable[] elements)
        {
            return elements.Length < 1 ? Empty : new DerSequence(elements, clone: false);
        }

        internal static int GetEncodingLength(int contentsLength) =>
            Asn1OutputStream.GetLengthOfEncodingDL(Asn1Tags.Sequence, contentsLength);
    }
}
