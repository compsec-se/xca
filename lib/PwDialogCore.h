/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2011 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#ifndef __PWDIALOGCORE_H
#define __PWDIALOGCORE_H

#include <QByteArray>
#include <QScopedValueRollback>
#include "Passwd.h"
#include "pass_info.h"

class PwDialogUI_i
{
  public:
	virtual enum open_result execute(pass_info *p, Passwd *passwd,
			bool write = false, bool abort = false) = 0;
	virtual ~PwDialogUI_i() { };
};

class PwDialogCore
{
  private:
	static PwDialogUI_i *pwdialog;
	static const Passwd *exportPassword;

  public:
	class ExportPassword {
		QScopedValueRollback<const Passwd *> guard;
	public:
		explicit ExportPassword(Passwd &pass) : guard(exportPassword, &pass) {}
	};
	static Passwd cmdline_passwd;
	static enum open_result executeDatabase(pass_info *p, Passwd *passwd,
			bool write = false, bool abort = false);
	static enum open_result executeExport(pass_info *p, Passwd *passwd);
	static enum open_result execute(pass_info *p, Passwd *passwd,
			bool write = false, bool abort = false);
	static int pwCallback(char *buf, int size, int rwflag, void *userdata);
	static void setGui(PwDialogUI_i *p);
};
#endif
