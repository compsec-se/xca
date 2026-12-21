/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2018 - 2020 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <stdio.h>
#include <string.h>

#include "base.h"
#include "func.h"
#include "XcaProgress.h"

void XcaProgressCmd::stop()
{
	fputs(" finished.\n", ConsoleOutput::messageStream());
}

void XcaProgressCmd::start(const QString &what, int)
{
	fprintf(ConsoleOutput::messageStream(), "\n%s\n", CCHAR(what));
}

void XcaProgressCmd::increment()
{
	static const char *spinner = "|/-\\";
	FILE *stream = ConsoleOutput::messageStream();
	fprintf(stream, "\rGenerating %c ...", spinner[i++%4]);
	fflush(stream);
}

XcaProgress_i *XcaProgress::progress;

XcaProgress::XcaProgress(const QString &what, int max)
{
	if (!progress)
		progress = new XcaProgressCmd();
	progress->start(what, max);
}

XcaProgress::~XcaProgress()
{
	progress->stop();
}

void XcaProgress::increment()
{
	progress->increment();
}

void XcaProgress::setGui(XcaProgress_i *p)
{
	delete progress;
	progress = p;
}
