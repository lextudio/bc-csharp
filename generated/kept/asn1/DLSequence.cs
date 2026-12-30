using System;
using System.Collections.Generic;

using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Asn1
{
    partial class DLSequence
    {

        /// <summary>
        /// Create a <see cref="DLSequence"/> holding the elements of all the given sequences, in order.
        /// </summary>
        /// <param name="sequences">The sequences to concatenate, or null.</param>
        /// <returns>The concatenated <see cref="DLSequence"/>.</returns>
        public static new DLSequence Concatenate(params Asn1Sequence[] sequences)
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

        /// <summary>Create a <see cref="DLSequence"/> holding two elements.</summary>
        /// <param name="element1">The first element.</param>
        /// <param name="element2">The second element.</param>
        /// <returns>The new <see cref="DLSequence"/>.</returns>
        public static new DLSequence FromElements(Asn1Encodable element1, Asn1Encodable element2) =>
            new DLSequence(element1, element2);

        /// <summary>Create a <see cref="DLSequence"/> from an array of elements.</summary>
        /// <param name="elements">The elements.</param>
        /// <returns>The new <see cref="DLSequence"/>.</returns>
        public static new DLSequence FromElements(Asn1Encodable[] elements)
        {
            if (elements == null)
                throw new ArgumentNullException(nameof(elements));

            return elements.Length < 1 ? Empty : new DLSequence(elements);
        }

        /// <summary>Create a <see cref="DLSequence"/> with the elements of another sequence.</summary>
        /// <param name="sequence">The sequence.</param>
        /// <returns>The new <see cref="DLSequence"/>, or the argument itself if it is already of this type.</returns>
        public static new DLSequence FromSequence(Asn1Sequence sequence)
        {
            if (sequence is DLSequence dlSequence)
                return dlSequence;

            return WithElements(sequence.elements);
        }

        /// <summary>Create a <see cref="DLSequence"/> by applying a function to each element of the source.</summary>
        /// <param name="sequence">The source sequence.</param>
        /// <param name="func">The function to apply to each element.</param>
        /// <returns>The new <see cref="DLSequence"/>.</returns>
        public static new DLSequence Map(Asn1Sequence sequence, Func<Asn1Encodable, Asn1Encodable> func)
        {
            return sequence.Count < 1 ? Empty : new DLSequence(sequence.MapElements(func), clone: false);
        }

        /// <summary>Create a <see cref="DLSequence"/> by applying a function to each element of the source.</summary>
        /// <param name="ts">The source array.</param>
        /// <param name="func">The function to apply to each element.</param>
        /// <returns>The new <see cref="DLSequence"/>.</returns>
        public static new DLSequence Map<T>(T[] ts, Func<T, Asn1Encodable> func)
        {
            return ts.Length < 1 ? Empty : new DLSequence(CollectionUtilities.Map(ts, func), clone: false);
        }

        /// <summary>Create a <see cref="DLSequence"/> by applying a function to each element of the source.</summary>
        /// <param name="c">The source collection.</param>
        /// <param name="func">The function to apply to each element.</param>
        /// <returns>The new <see cref="DLSequence"/>.</returns>
        public static new DLSequence Map<T>(IReadOnlyCollection<T> c, Func<T, Asn1Encodable> func)
        {
            return c.Count < 1 ? Empty : new DLSequence(CollectionUtilities.Map(c, func), clone: false);
        }

        internal static new DLSequence WithElements(Asn1Encodable[] elements)
        {
            return elements.Length < 1 ? Empty : new DLSequence(elements, clone: false);
        }
    }
}
