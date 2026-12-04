package family.intercom.android

import android.app.Application

class IntercomApplication : Application() {
    val repository by lazy { ChatRepository(this) }
}
