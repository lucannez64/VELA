package com.vela.android

import android.app.Application
import android.content.Context
import com.vela.android.core.AppLanguage
import com.vela.android.core.CoreMessages
import com.vela.android.core.VelaRepositories

class VelaApplication : Application() {
    override fun attachBaseContext(base: Context) {
        super.attachBaseContext(AppLanguage.wrap(base))
    }

    override fun onCreate() {
        super.onCreate()
        CoreMessages.init(this)
        VelaRepositories.init(this)
    }
}
