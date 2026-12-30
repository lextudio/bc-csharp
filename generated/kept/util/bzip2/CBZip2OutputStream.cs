/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements. See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

/*
 * This package is based on the work done by Keiron Liddle, Aftex Software
 * <keiron@aftexsw.com> to whom the Ant project is very grateful for his
 * great code.
 */

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;

using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Utilities.Bzip2
{
    partial class CBZip2OutputStream
    {

        /// <summary>Dispose of this stream without disposing of the underlying stream.</summary>
        /// <param name="disposing">true when called from <c>Dispose</c>, false when called from a finalizer.</param>
        protected void Detach(bool disposing)
        {
            if (disposing)
            {
                ImplDisposing(disposeOutput: false);
            }
            base.Dispose(disposing);
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                ImplDisposing(disposeOutput: true);
            }
            base.Dispose(disposing);
        }

        private void ImplDisposing(bool disposeOutput)
        {
            if (!closed)
            {
                Finish();
                closed = true;
                if (disposeOutput)
                {
                    this.bsStream.Dispose();
                }
            }
        }
    }

    /// <summary>
    /// A <see cref="CBZip2OutputStream"/> that leaves the underlying stream open when it is disposed.
    /// </summary>
    public class CBZip2OutputStreamLeaveOpen
        : CBZip2OutputStream
    {
        /// <summary>Create a new <see cref="CBZip2OutputStreamLeaveOpen"/>.</summary>
        /// <param name="outStream">The output stream.</param>
        public CBZip2OutputStreamLeaveOpen(Stream outStream)
            : base(outStream)
        {
        }

        /// <summary>Create a new <see cref="CBZip2OutputStreamLeaveOpen"/>.</summary>
        /// <param name="outStream">The output stream.</param>
        /// <param name="blockSize">The block size in bytes.</param>
        public CBZip2OutputStreamLeaveOpen(Stream outStream, int blockSize)
            : base(outStream, blockSize)
        {
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            Detach(disposing);
        }
    }
}
